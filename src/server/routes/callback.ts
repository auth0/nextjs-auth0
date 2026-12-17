import { NextRequest, NextResponse } from "next/server.js";
import type { StateData, TransactionData } from "@auth0/auth0-server-js";

import {
  AuthorizationCodeGrantError,
  AuthorizationError,
  ConnectAccountError,
  ConnectAccountErrorCodes,
  InvalidConfigurationError,
  InvalidStateError,
  MissingStateError,
  OAuth2Error,
  PoppyError,
  PoppyErrorCode,
  SdkError
} from "../../errors/index.js";
import { RESPONSE_TYPES, type SessionData } from "../../types/index.js";
import { transferCookies } from "../../utils/anonymous-session-constants.js";
import { resolveAppBaseUrl } from "../../utils/app-base-url.js";
import { MISSING_SESSION_MESSAGE } from "../../utils/constants.js";
import { createAuthCompletePostMessageResponse } from "../../utils/html-helpers.js";
import { normalizeDomain } from "../../utils/normalize.js";
import { createRouteUrl } from "../../utils/pathUtils.js";
import { retrieveAccessToken } from "../auth/access-token.js";
import {
  completeConnectAccount,
  isConnectTransaction,
  issuerOf,
  transactionIdentifier,
  type ConnectTransaction
} from "../auth/connected-accounts.js";
import { finalizeSession } from "../auth/hooks.js";
import {
  CONNECT_ACCOUNT_SCOPE,
  myAccountAudience
} from "../auth/my-account.js";
import { readSession } from "../auth/session.js";
import { getDpopRequestOptions } from "../dpop/dpop-key-pair.js";
import { middlewareContext } from "../engine/adapters/context.js";
import { sessionDomainOf } from "../engine/adapters/session-mapper.js";
import type { Engine, EngineSetup } from "../engine/create-engine.js";
import { toTokenSet } from "../fetcher/create-fetcher.js";
import type { OnCallbackContext, OnCallbackHook } from "../types/hooks.js";
import { isSameUserAndOrg, MY_ORG_PERMISSIONS_CLAIM } from "../user.js";
import { addCacheControlHeadersForSession } from "../utils/cache-control.js";

type InteractiveLoginResult = Awaited<
  ReturnType<Engine["completeInteractiveLogin"]>
>;

/**
 * What the login stores in the transaction as `appState`.
 */
interface LoginAppState {
  returnTo?: string;
  challengeMode?: "redirect" | "popup";
}

/**
 * Route: GET /auth/callback. The engine exchanges the code and builds the session; just before it
 * saves, it calls the hook below, which runs `onCallback`, then `beforeSessionSaved`. Anything
 * thrown there stops the save.
 *
 * A passwordless magic link returns here too: its transaction has no PKCE verifier (the
 * engine's marker for it), and the engine completes it with `completePasswordlessMagicLink`.
 */
export async function handleCallback(
  req: NextRequest,
  setup: EngineSetup
): Promise<NextResponse> {
  const { config } = setup;
  const state = req.nextUrl.searchParams.get("state");

  // Without parallel transactions the engine sends no `state`, so none comes back.
  if (!state && config.enableParallelTransactions) {
    return handleCallbackError(new MissingStateError(), {}, req, setup);
  }

  const scratch = NextResponse.next();
  const ctx = middlewareContext(req, scratch);

  // Read the transaction here too, so errors can carry `returnTo`.
  const found = await findTransaction(setup, state, ctx);
  if (!found) {
    return onCallbackOf(setup)(new InvalidStateError(), {}, null);
  }

  const { transaction, identifier, magicLink } = found;
  const appState = transaction.appState as LoginAppState | undefined;
  const appBaseUrl = resolveAppBaseUrl(config.appBaseUrl, req);
  // Reported by the engine once the code is exchanged; `false` until then.
  let anonymousSessionLinked: boolean | undefined;
  const callbackCtx = (): OnCallbackContext => ({
    responseType: RESPONSE_TYPES.CODE,
    // The engine's magic-link transaction has no `returnTo`, so `signInReturnToPath` is used.
    returnTo: magicLink ? config.signInReturnToPath : appState?.returnTo,
    challengeMode: appState?.challengeMode || "redirect",
    appBaseUrl,
    anonymousSessionLinked: anonymousSessionLinked ?? false
  });
  // The context is built when the error happens, so it has the `anonymousSessionLinked` the
  // engine reported by then.
  const fail = (error: SdkError) =>
    handleCallbackError(error, callbackCtx(), req, setup, identifier);

  // The `state` stored in the transaction must be the one that came back.
  if (
    config.enableParallelTransactions &&
    typeof transaction.state === "string" &&
    transaction.state !== state
  ) {
    return fail(unknownAuthorizationError());
  }

  if (isConnectTransaction(transaction)) {
    return handleConnectCallback(req, setup, ctx, scratch, {
      transaction,
      identifier,
      appBaseUrl
    });
  }

  if (!magicLink && (await hasWrongIssuer(setup, req, transaction))) {
    return fail(unknownAuthorizationError());
  }

  // A popup login (answered with a page that posts the result to the opener window). Enterprise
  // Connect saves no session, and `/auth/login` refuses a popup in that mode.
  if (
    appState?.challengeMode === "popup" &&
    !magicLink &&
    !config.options.enterpriseConnect
  ) {
    return handlePopupCallback(req, setup, {
      ctx,
      scratch,
      identifier,
      callbackCtx: (linked) => ({
        ...callbackCtx(),
        anonymousSessionLinked: linked
      })
    });
  }

  // The engine derives `redirect_uri` from this URL: the one sent at login, never the raw request.
  const callbackUrl = createRouteUrl(config.routes.callback, appBaseUrl);
  callbackUrl.search = req.nextUrl.search;

  const requestOptions = await getDpopRequestOptions(config);
  const engine = await setup.getEngine();
  const onCallback = onCallbackOf(setup);

  let res: NextResponse | undefined;
  let hookFailed = false;
  let noIdToken = false;
  const loginOptions = {
    beforeSessionSaved: async (
      stateData: StateData,
      {
        idTokenClaims,
        anonymousSessionLinked: linked
      }: {
        idTokenClaims?: Record<string, unknown>;
        anonymousSessionLinked?: boolean;
      }
    ) => {
      anonymousSessionLinked = linked;
      // Nothing is saved without an identity: the engine would write a session with no user, or
      // keep the user of a session that is already there and attach the new tokens to it.
      if (!idTokenClaims) {
        noIdToken = true;
        throw new Error("The token response has no ID token.");
      }
      try {
        const session = setup.sessionMapper.toSessionData(stateData);
        res = await onCallback(null, callbackCtx(), session);
        const final = await finalizeSession(config, session, stateData.idToken);
        return setup.sessionMapper.toStateData(final);
      } catch (e) {
        hookFailed = true;
        throw e;
      }
    }
  };
  // The engine reads the session the browser holds, to merge it. A session that cannot be read
  // must not stop the login, which replaces it.
  const loginCtx = { ...ctx, ignoreReadErrors: true };
  try {
    let result: InteractiveLoginResult | undefined;
    if (magicLink) {
      // Never in Enterprise Connect mode: the engine refuses passwordless there, so no
      // magic link was sent.
      await engine.completePasswordlessMagicLink(
        callbackUrl,
        loginCtx,
        requestOptions,
        loginOptions
      );
    } else {
      result = await engine.completeInteractiveLogin(
        callbackUrl,
        loginCtx,
        requestOptions,
        loginOptions
      );
    }

    if (result && config.options.enterpriseConnect) {
      anonymousSessionLinked = result.anonymousSessionLinked;
      if (!result.idTokenClaims) {
        return fail(noIdTokenError());
      }
      // Auth0 is only an SSO relay: no session is saved, so the hook did not run. `onCallback`
      // is the only way a cookie reaches the browser.
      try {
        res = await onCallback(
          null,
          callbackCtx(),
          enterpriseSession(
            setup,
            result,
            typeof config.domain === "function" ? transaction.domain : undefined
          )
        );
      } catch (e) {
        hookFailed = true;
        throw e;
      }
      if (!res) {
        console.warn(
          "[nextjs-auth0] onCallback returned a falsy value in Enterprise Connect mode. " +
            "Ensure your hook returns a NextResponse on all code paths — the response is the " +
            "only way a session cookie reaches the browser in this mode."
        );
        return res;
      }
    }

    // An agent's browser join (the `poppy` option). The engine saved the guest, or the signed-in
    // agent's session, itself and did not call `beforeSessionSaved`. `onCallback` is not called
    // either: both hooks are written for people, and would treat the agent as a customer. The
    // browser goes to `returnTo`, as the default `onCallback` sends it.
    if (result?.poppy) {
      anonymousSessionLinked = result.anonymousSessionLinked;
      // No session: an agent's guest is not a user.
      res = await defaultOnCallback(null, callbackCtx(), null);
    }
  } catch (e) {
    if (noIdToken) {
      return fail(noIdTokenError());
    }
    // `onCallback` and `beforeSessionSaved` errors reach the app as thrown.
    if (hookFailed) {
      throw e;
    }
    const error = await setup.errors.toSdkError(e, "callback", { callbackUrl });
    if (!(error instanceof SdkError)) {
      throw error;
    }
    return fail(error);
  }

  if (!res) {
    throw new InvalidConfigurationError(
      "The login finished without running the onCallback hook."
    );
  }
  // The session (or id) cookie and the transaction delete, written by the engine.
  transferCookies(scratch, res);
  if (!config.options.enterpriseConnect) {
    addCacheControlHeadersForSession(res);
  }
  return res;
}

/**
 * The return from a connect account flow (a `connect_code` callback): the account is created
 * at the My Account API from the `connect_code`, then `onCallback` gets the connected account and
 * the session, and the transaction is deleted on its response. Any failure (no session, the My
 * Account API token, the API call) goes to `onCallback` as the error.
 *
 * The engine saves the session when it refreshes the My Account API token; that save (a new
 * refresh token) goes out on the response, also when the callback fails.
 */
async function handleConnectCallback(
  req: NextRequest,
  setup: EngineSetup,
  ctx: ReturnType<typeof middlewareContext>,
  scratch: NextResponse,
  {
    transaction,
    identifier,
    appBaseUrl
  }: {
    transaction: ConnectTransaction;
    identifier: string;
    appBaseUrl: string;
  }
): Promise<NextResponse> {
  const callbackCtx: OnCallbackContext = {
    responseType: RESPONSE_TYPES.CONNECT_CODE,
    returnTo: transaction.returnTo,
    challengeMode: "redirect",
    appBaseUrl,
    anonymousSessionLinked: false
  };
  // A session the engine saved while getting the My Account API token (a refresh, or the save
  // before `mfa_required`) goes out on the error response too, as on `/auth/connect`: with refresh
  // token rotation, the old refresh token is no longer valid.
  const fail = async (error: SdkError) => {
    const res = await handleCallbackError(
      error,
      callbackCtx,
      req,
      setup,
      identifier
    );
    if (scratch.cookies.getAll().length > 0) {
      transferCookies(scratch, res);
      addCacheControlHeadersForSession(res);
    }
    return res;
  };

  const { state, error: sessionError } = await readSession(setup, ctx);
  if (sessionError || !state) {
    return fail(
      sessionError ||
        new ConnectAccountError({
          code: ConnectAccountErrorCodes.MISSING_SESSION,
          message: MISSING_SESSION_MESSAGE
        })
    );
  }

  const issuer = await issuerOf(setup, ctx);
  const result = await retrieveAccessToken(setup, ctx, {
    audience: myAccountAudience(issuer),
    scope: CONNECT_ACCOUNT_SCOPE
  });
  if (result.error) {
    return fail(result.error);
  }

  const completed = await completeConnectAccount(setup, issuer, {
    token: toTokenSet(result.accessToken),
    authSession: transaction.authSession,
    connectCode: req.nextUrl.searchParams.get("connect_code")!,
    redirectUri: createRouteUrl(
      setup.config.routes.callback,
      appBaseUrl
    ).toString(),
    codeVerifier: transaction.codeVerifier
  });
  if (completed.error) {
    return fail(completed.error);
  }

  const res = await onCallbackOf(setup)(
    null,
    { ...callbackCtx, connectedAccount: completed.connectedAccount },
    setup.sessionMapper.toSessionData(state)
  );
  await setup.transactionStore.delete(identifier, middlewareContext(req, res));
  if (result.refreshed) {
    transferCookies(scratch, res);
    addCacheControlHeadersForSession(res);
  }
  return res;
}

/**
 * The return of a popup login (`challengeMode: "popup"`), answered with a page that posts the
 * result to the opener window. The engine exchanges the code and runs its checks as for any login,
 * and it would merge into the stored session; the hook below decides what is saved instead, with
 * these rules:
 * - with a session: the new token goes into `accessTokens`, replacing an entry for the same
 *   audience; the login token, `internal` (so `createdAt` and the session ceiling) and the other
 *   fields are kept; the new ID token (and a new refresh token, when there is one) replaces the
 *   old one, and its claims are added to `user`.
 * - without a session (it ended while the window was open), or when the login is not the stored
 *   session's (another user, issuer or organization, or the stored user is a signed-in agent): the
 *   session the engine built, as for a normal login.
 * - a session stored for another domain (resolver mode): nothing is saved.
 * - an answer without an ID token: the exchange fails.
 * `beforeSessionSaved` runs on the merged session (with the session read before the exchange as
 * `previousSession`, when there was one), then `onCallback` with it; its response is not used.
 * The answer is the page that posts the result to the opener window and closes.
 */
async function handlePopupCallback(
  req: NextRequest,
  setup: EngineSetup,
  {
    ctx,
    scratch,
    identifier,
    callbackCtx
  }: {
    ctx: ReturnType<typeof middlewareContext>;
    scratch: NextResponse;
    identifier: string;
    callbackCtx: (anonymousSessionLinked: boolean) => OnCallbackContext;
  }
): Promise<NextResponse> {
  const { config } = setup;
  // Read before the exchange, as the engine would merge into it; the domain is checked after the
  // exchange.
  const { state: existing, error: sessionError } = await readSession(
    setup,
    ctx
  );

  const callbackUrl = createRouteUrl(
    config.routes.callback,
    resolveAppBaseUrl(config.appBaseUrl, req)
  );
  callbackUrl.search = req.nextUrl.search;
  const requestOptions = await getDpopRequestOptions(config);
  const engine = await setup.getEngine();
  const onCallback = onCallbackOf(setup);

  let anonymousSessionLinked = false;
  let saved: SessionData | undefined;
  let hookFailed = false;
  let noIdToken = false;
  try {
    const result = await engine.completeInteractiveLogin(
      callbackUrl,
      ctx,
      requestOptions,
      {
        beforeSessionSaved: async (
          stateData: StateData,
          {
            idTokenClaims,
            anonymousSessionLinked: linked
          }: {
            idTokenClaims?: Record<string, unknown>;
            anonymousSessionLinked?: boolean;
          }
        ) => {
          anonymousSessionLinked = linked ?? false;
          // An answer without an ID token fails the exchange, as on a normal login.
          if (!idTokenClaims) {
            noIdToken = true;
            throw new Error("The token response has no ID token.");
          }
          if (sessionError) {
            throw new PopupFailure(
              sessionError.code || "session_domain_mismatch",
              sessionError.message
            );
          }
          try {
            // Another owner gets the session the engine built from this login alone.
            const continued =
              existing &&
              isSameOwner(existing, idTokenClaims, !!config.options.poppy)
                ? existing
                : undefined;
            const merged = continued
              ? mergePopupState(continued, stateData, idTokenClaims)
              : stateData;
            const final = await finalizeSession(
              config,
              setup.sessionMapper.toSessionData(merged),
              stateData.idToken,
              // A copy: the merged session shares objects with `continued`.
              continued &&
                setup.sessionMapper.toSessionData(structuredClone(continued))
            );
            await onCallback(null, callbackCtx(anonymousSessionLinked), final);
            saved = final;
            return setup.sessionMapper.toStateData(final);
          } catch (e) {
            hookFailed = true;
            throw e;
          }
        }
      }
    );

    // An agent's browser join (the `poppy` option). A guest joins through the redirect callback
    // only. The refusal is answered here, so the guest cookie the engine wrote on `scratch` never
    // reaches the browser. A signed-in agent's session was saved by the engine, which did not call
    // the hooks.
    if (result.poppy) {
      anonymousSessionLinked = result.anonymousSessionLinked ?? false;
      if (result.poppy.state === "guest") {
        return handleCallbackError(
          new PoppyError(PoppyErrorCode.GUEST_NOT_SUPPORTED),
          callbackCtx(anonymousSessionLinked),
          req,
          setup,
          identifier
        );
      }
      const res = popupResponse(setup, {
        success: true,
        user: { sub: result.poppy.sub }
      });
      transferCookies(scratch, res);
      addCacheControlHeadersForSession(res);
      return res;
    }
  } catch (e) {
    if (noIdToken) {
      return handleCallbackError(
        noIdTokenError(),
        callbackCtx(anonymousSessionLinked),
        req,
        setup,
        identifier
      );
    }
    // Nothing was saved; the engine has already deleted the transaction.
    if (e instanceof PopupFailure) {
      const res = popupResponse(setup, {
        success: false,
        error: { code: e.code, message: e.message }
      });
      transferCookies(scratch, res);
      return res;
    }
    // `onCallback` and `beforeSessionSaved` errors reach the app as thrown.
    if (hookFailed) {
      throw e;
    }
    const error = await setup.errors.toSdkError(e, "callback", { callbackUrl });
    if (!(error instanceof SdkError)) {
      throw error;
    }
    return handleCallbackError(
      error,
      callbackCtx(anonymousSessionLinked),
      req,
      setup,
      identifier
    );
  }

  if (!saved) {
    throw new InvalidConfigurationError(
      "The login finished without running the onCallback hook."
    );
  }
  const res = popupResponse(setup, {
    success: true,
    user: { sub: saved.user.sub, email: saved.user.email }
  });
  // The session cookie, the transaction delete and the anonymous session clear, written by the
  // engine.
  transferCookies(scratch, res);
  addCacheControlHeadersForSession(res);
  return res;
}

/**
 * Whether the login belongs to the stored session. It does not when the user (`sub`) or the
 * organization differs (`isSameUserAndOrg`, as for the My Org permissions claim: a value missing
 * on either side is not a difference), when the issuer differs, or, with the `poppy` option, when
 * the stored user is a signed-in agent: a person's login must not inherit the agent. The session
 * is then not merged into: the engine has built a new one from this login.
 */
function isSameOwner(
  existing: StateData,
  idTokenClaims: Record<string, unknown>,
  poppy: boolean
): boolean {
  const user = existing.user as Record<string, unknown> | undefined;
  const otherIssuer =
    idTokenClaims.iss !== undefined &&
    user?.iss !== undefined &&
    idTokenClaims.iss !== user.iss;
  return (
    isSameUserAndOrg(user, idTokenClaims) &&
    !otherIssuer &&
    !(poppy && holdsAgentAct(user))
  );
}

/**
 * Whether the user is a signed-in agent, by the engine's rule: its `act` is an object with a
 * `poppy_sid`. Any other `act` (a token exchange actor, for example) is a person's.
 */
function holdsAgentAct(user: Record<string, unknown> | undefined): boolean {
  const act = user?.act;
  return (
    typeof act === "object" &&
    act !== null &&
    !Array.isArray(act) &&
    Object.prototype.hasOwnProperty.call(act, "poppy_sid")
  );
}

/**
 * The popup merge on the engine's state: `existing` is the session read before the exchange,
 * `stateData` the one the engine built from it. The new token is the entry the engine added; it
 * is found by its access token, as a merge can append, replace or (on a change of user or
 * organization) start over.
 */
function mergePopupState(
  existing: StateData,
  stateData: StateData,
  idTokenClaims: Record<string, unknown>
): StateData {
  const known = new Set(existing.tokenSets.map((t) => t.accessToken));
  const issued = stateData.tokenSets.find((t) => !known.has(t.accessToken));
  const [primary, ...others] = existing.tokenSets;

  let tokenSets = existing.tokenSets;
  if (issued) {
    // The entries after the login token are the session's `accessTokens`, keyed on audience alone.
    const index = others.findIndex((t) => t.audience === issued.audience);
    const accessTokens =
      index >= 0
        ? others.map((t, i) => (i === index ? issued : t))
        : [...others, issued];
    tokenSets = primary ? [primary, ...accessTokens] : accessTokens;
  }

  const user = { ...existing.user, ...idTokenClaims } as NonNullable<
    StateData["user"]
  >;
  // The spread would carry the stored My Org permissions onto a different user or organization
  // when the new ID token has none of its own, so they are removed. A session stored for
  // another domain never gets here: the popup refuses it.
  if (
    idTokenClaims[MY_ORG_PERMISSIONS_CLAIM] === undefined &&
    !isSameUserAndOrg(existing.user, idTokenClaims)
  ) {
    delete user[MY_ORG_PERMISSIONS_CLAIM];
  }

  return {
    ...existing,
    tokenSets,
    refreshToken: stateData.refreshToken ?? existing.refreshToken,
    idToken: stateData.idToken,
    user
  };
}

/**
 * A popup login that ends without a session saved, answered to the opener window without
 * `onCallback`.
 */
class PopupFailure extends Error {
  constructor(
    readonly code: string,
    message: string
  ) {
    super(message);
  }
}

/**
 * The page that posts the result of a popup login to the opener window, with the app's CSP nonce.
 */
function popupResponse(
  setup: EngineSetup,
  result:
    | { success: true; user: { sub: string; email?: string } }
    | { success: false; error: { code: string; message: string } }
): NextResponse {
  return createAuthCompletePostMessageResponse({
    ...result,
    nonce: setup.config.options.cspNonce
  });
}

/**
 * `onCallback` gets the error and returns the response; the transaction of this login is deleted
 * on it so it does not pile up. A popup login gets the page for the opener window instead, and
 * `onCallback` still sees the error.
 */
async function handleCallbackError(
  error: SdkError,
  ctx: OnCallbackContext,
  req: NextRequest,
  setup: EngineSetup,
  identifier?: string
): Promise<NextResponse> {
  const onCallbackResponse = await onCallbackOf(setup)(error, ctx, null);
  const res =
    ctx.challengeMode === "popup"
      ? popupResponse(setup, {
          success: false,
          error: {
            code: error.code || "callback_error",
            message: error.message
          }
        })
      : onCallbackResponse;
  if (identifier) {
    await setup.transactionStore.delete(
      identifier,
      middlewareContext(req, res)
    );
  }
  return res;
}

/**
 * The check of the `iss` in the callback URL, which the engine reports as any other request
 * failure. Static mode reads the issuer, and whether Auth0 always sends `iss`, from the discovery
 * document. Resolver mode has no access to it, so only a wrong `iss` is caught, against the
 * domain stored in the transaction. A discovery failure is left to the code exchange to report.
 */
async function hasWrongIssuer(
  setup: EngineSetup,
  req: NextRequest,
  transaction: TransactionData
): Promise<boolean> {
  const iss = req.nextUrl.searchParams.get("iss");
  if (typeof setup.config.domain !== "function") {
    try {
      const metadata = await (
        await setup.getEngine()
      ).authClient.getServerMetadata();
      return iss === null
        ? metadata.authorization_response_iss_parameter_supported === true
        : iss !== metadata.issuer;
    } catch {
      return false;
    }
  }
  if (iss === null || !transaction.domain) {
    return false;
  }
  // The transaction keeps the domain as the engine stores it: the host, with the issuer's path.
  try {
    return sessionDomainOf(normalizeDomain(iss).issuer) !== transaction.domain;
  } catch {
    return true;
  }
}

/**
 * The transaction of this login and where it was read. A magic link has no PKCE verifier (the
 * engine's marker for it); the engine stores it under the same identifier as any other login.
 */
async function findTransaction(
  setup: EngineSetup,
  state: string | null,
  ctx: ReturnType<typeof middlewareContext>
): Promise<
  | { transaction: TransactionData; identifier: string; magicLink: boolean }
  | undefined
> {
  const identifier = transactionIdentifier(setup, state);
  const transaction = await readTransaction(setup, identifier, ctx);
  return transaction
    ? { transaction, identifier, magicLink: !transaction.codeVerifier }
    : undefined;
}

async function readTransaction(
  setup: EngineSetup,
  identifier: string,
  ctx: ReturnType<typeof middlewareContext>
): Promise<TransactionData | undefined> {
  try {
    return await setup.transactionStore.get(identifier, ctx);
  } catch {
    // A cookie that cannot be read is no transaction.
    return undefined;
  }
}

/**
 * The code exchange asks for an ID token, so a response without one is the same failure as any
 * other bad code exchange.
 */
function noIdTokenError(): AuthorizationCodeGrantError {
  return new AuthorizationCodeGrantError({
    cause: new OAuth2Error({ code: "unknown_error" })
  });
}

/**
 * The error for a callback whose `state` or `iss` does not match the transaction.
 */
function unknownAuthorizationError(): AuthorizationError {
  return new AuthorizationError({
    cause: new OAuth2Error({ code: "unknown_error" })
  });
}

/**
 * The session `onCallback` sees in Enterprise Connect mode. The engine keeps nothing there, so it
 * returns the login's tokens and the session ceiling, and the session is built from them as for
 * any other login: `mcd` only in resolver mode, from the domain of the login, and no refresh
 * token (Enterprise Connect clients get none).
 */
function enterpriseSession(
  setup: EngineSetup,
  result: InteractiveLoginResult,
  domain: string | undefined
): SessionData {
  return setup.sessionMapper.toSessionData({
    user: result.user,
    idToken: result.idToken,
    tokenSets: result.tokenSet ? [result.tokenSet] : [],
    ...(domain && { domain }),
    sessionExpiresAt: result.sessionExpiresAt,
    internal: {
      sid: result.idTokenClaims?.sid,
      createdAt: Math.floor(Date.now() / 1000)
    }
  } as StateData);
}

function onCallbackOf(setup: EngineSetup): OnCallbackHook {
  return setup.config.options.onCallback ?? defaultOnCallback;
}

const defaultOnCallback: OnCallbackHook = async (error, ctx) => {
  if (error) {
    return new NextResponse(error.message, { status: 500 });
  }
  if (!ctx.appBaseUrl) {
    throw new InvalidConfigurationError(
      "appBaseUrl could not be resolved for the callback redirect."
    );
  }
  return NextResponse.redirect(
    createRouteUrl(ctx.returnTo || "/", ctx.appBaseUrl).toString()
  );
};
