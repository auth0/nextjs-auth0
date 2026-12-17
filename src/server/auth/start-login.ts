import { NextResponse } from "next/server.js";
import { calculateJwkThumbprint, exportJWK } from "jose";

import {
  DPoPError,
  DPoPErrorCode,
  InvalidConfigurationError,
  SdkError
} from "../../errors/index.js";
import type { StartInteractiveLoginOptions } from "../../types/index.js";
import { transferCookies } from "../../utils/anonymous-session-constants.js";
import { resolveAppBaseUrl } from "../../utils/app-base-url.js";
import { parseNonNegativeIntegerParam } from "../../utils/authorization-params-helpers.js";
import { MAX_TRANSACTION_FIELD_BYTES } from "../../utils/constants.js";
import { createRouteUrl } from "../../utils/pathUtils.js";
import { getScopeForAudience } from "../../utils/scope-helpers.js";
import { toSafeRedirect } from "../../utils/url-helpers.js";
import { getDpopKeyPair } from "../dpop/dpop-key-pair.js";
import {
  copyToCookieStore,
  requestContext
} from "../engine/adapters/context.js";
import {
  withoutUnsupportedParams,
  type EngineSetup
} from "../engine/create-engine.js";
import type { PagesRouterRequest } from "../types/index.js";

// `returnTo` is stored in the transaction cookie, so it is capped (`MAX_TRANSACTION_FIELD_BYTES`).
let clampWarned = false;

/**
 * Starts a login: the redirect to Auth0 with the transaction cookie.
 *
 * The engine builds the authorize URL, PKCE and `state` and writes the transaction; this adds what
 * is ours: the callback URL, a safe `returnTo`, a scope map resolved for the audience and
 * `dpop_jkt`.
 */
export async function startLogin(
  setup: EngineSetup,
  options: StartInteractiveLoginOptions = {},
  input?: Request | PagesRouterRequest
): Promise<NextResponse> {
  const { config } = setup;
  const { ctx, scratch, nextReq } = await requestContext(input);

  const appBaseUrl = resolveAppBaseUrl(config.appBaseUrl, nextReq);
  // Must be registered with the authorization server.
  const redirectUri = createRouteUrl(config.routes.callback, appBaseUrl);
  const returnTo = resolveReturnTo(
    options.returnTo,
    (config.authorizationParameters.redirect_uri as string | undefined) ||
      appBaseUrl,
    config.signInReturnToPath
  );

  const challengeMode = options.challengeMode || "redirect";
  if (challengeMode !== "redirect" && challengeMode !== "popup") {
    throw new InvalidConfigurationError(
      `Invalid challengeMode: ${challengeMode}. Expected 'redirect' or 'popup'.`
    );
  }
  // The call's parameters go to the engine as they are: it puts them over its defaults and leaves
  // out a `null` or `undefined`, so a call can remove a configured value such as `audience`. Not
  // `scope` or `organization`: for those the engine uses the configured value when the call's is
  // `null`, and it refuses a blank organization. What it cannot do is ours: ignore the parameters
  // it does not honor, resolve a scope map for the audience of this login, leave out a blank
  // organization, and check `max_age`.
  const { audience, scope, max_age } = {
    ...config.authorizationParameters,
    ...options.authorizationParameters
  };
  const authorizationParams: Record<string, unknown> = {
    ...withoutUnsupportedParams(options.authorizationParameters ?? {}),
    redirect_uri: redirectUri.toString()
  };
  if (typeof scope === "object" && scope !== null) {
    authorizationParams.scope = getScopeForAudience(scope, audience);
  }
  // A blank organization is no organization: the engine refuses it. The configured one, if any,
  // is used.
  if (
    typeof authorizationParams.organization === "string" &&
    !authorizationParams.organization.trim()
  ) {
    delete authorizationParams.organization;
  }

  if (
    max_age != null &&
    parseNonNegativeIntegerParam("max_age", String(max_age)) === null
  ) {
    throw new InvalidConfigurationError(
      `Invalid max_age parameter: "${max_age}". Must be a non-negative integer.`
    );
  }

  const dpopKeyPair = await getDpopKeyPair(config);
  if (dpopKeyPair) {
    authorizationParams.dpop_jkt = await dpopThumbprint(dpopKeyPair);
  }

  const engine = await setup.getEngine();
  let authorizationUrl: URL;
  try {
    authorizationUrl = await setup.errors.callEngine("login", () =>
      engine.startInteractiveLogin(
        {
          authorizationParams,
          pushedAuthorizationRequests:
            config.options.pushedAuthorizationRequests,
          // `challengeMode` is stored only when it is not the default, to keep the transaction
          // cookie small. The callback reads it to answer a popup.
          appState: {
            returnTo,
            ...(challengeMode === "popup" && { challengeMode })
          }
        },
        ctx
      )
    );
  } catch (e) {
    // A failing domain resolver or bad configuration is thrown.
    if (e instanceof SdkError) {
      throw e;
    }
    // The response keeps the cause away from the browser; the server log has it.
    console.error("[nextjs-auth0] Failed to start the login:", e);
    return new NextResponse(
      "An error occurred while trying to initiate the login request.",
      { status: 500 }
    );
  }

  const res = NextResponse.redirect(authorizationUrl.toString());
  transferCookies(scratch, res);
  if (!input) {
    // A Server Action sends the live cookie store, not the response returned here.
    await copyToCookieStore(scratch);
  }
  return res;
}

/**
 * The path to go to after login (or a connect account flow): `returnTo` when it stays on the
 * app's origin, else the default. An unsafe or oversized value silently becomes the default.
 */
export function resolveReturnTo(
  returnTo: string | undefined,
  safeBaseUrl: string,
  fallback: string
): string {
  if (!returnTo) {
    return fallback;
  }
  const safe = toSafeRedirect(returnTo, new URL(safeBaseUrl));
  if (!safe) {
    return fallback;
  }
  const path = safe.pathname + safe.search + safe.hash;
  // `/.//evil.example` normalizes to the path `//evil.example` on the app's origin, which a
  // redirect built from the path alone (`new URL(returnTo, base)`) sends to another host. A
  // backslash is read as a slash, so `/\evil.example` is the same case.
  if (path.startsWith("//")) {
    return fallback;
  }
  if (new TextEncoder().encode(path).length <= MAX_TRANSACTION_FIELD_BYTES) {
    return path;
  }
  if (!clampWarned) {
    clampWarned = true;
    console.warn(
      `[auth0] returnTo value exceeds ${MAX_TRANSACTION_FIELD_BYTES} bytes; clamping to ${fallback} to keep the transaction cookie under the header size limit. Shorten the returnTo value in your application.`
    );
  }
  return fallback;
}

async function dpopThumbprint(
  keyPair: NonNullable<Awaited<ReturnType<typeof getDpopKeyPair>>>
): Promise<string> {
  try {
    return await calculateJwkThumbprint(await exportJWK(keyPair.publicKey));
  } catch (error) {
    throw new DPoPError(
      DPoPErrorCode.DPOP_JKT_CALCULATION_FAILED,
      "DPoP is enabled but failed to calculate key thumbprint (dpop_jkt). " +
        "This is required for secure DPoP binding. Please check your key configuration.",
      error instanceof Error ? error : undefined
    );
  }
}
