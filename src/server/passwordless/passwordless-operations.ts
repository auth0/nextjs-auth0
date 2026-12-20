import type { NextRequest } from "next/server.js";

import {
  PasswordlessStartError,
  PasswordlessVerifyError
} from "../../errors/index.js";
import type {
  PasswordlessDbChallenge,
  PasswordlessDbChallengeEmailOptions,
  PasswordlessDbChallengePhoneOptions,
  PasswordlessDbGetTokenOptions,
  PasswordlessStartOptions,
  PasswordlessVerifyOptions
} from "../../types/index.js";
import { resolveAppBaseUrl } from "../../utils/app-base-url.js";
import { mergeAuthorizationParamsIntoSearchParams } from "../../utils/authorization-params-helpers.js";
import { createRouteUrl } from "../../utils/pathUtils.js";
import { createLoginHook } from "../auth/hooks.js";
import { getDpopRequestOptions } from "../dpop/dpop-key-pair.js";
import type { CookieContext } from "../engine/adapters/context.js";
import type { EngineSetup } from "../engine/create-engine.js";

// The engine sets these on the magic link itself; the configured ones and the caller's are dropped.
const MAGIC_LINK_EXCLUDED_PARAMS = [
  "client_id",
  "redirect_uri",
  "response_type",
  "state",
  "nonce",
  "code_challenge",
  "code_challenge_method"
];

// The SDK takes these from the configuration, as the login transaction stores them: a caller's
// `authParams` cannot change them.
const MAGIC_LINK_CONFIGURED_ONLY_PARAMS = ["scope", "audience"];

/**
 * Sends a code (email or SMS) or a magic link. The engine sends the request; for a magic link it
 * also saves a transaction, completed by the callback route. An email `send` that is not `code` or
 * `link` is refused with `bad.send` before anything is sent. The magic link carries the
 * configured authorization parameters; the caller's `authParams` are not sent.
 */
export async function startPasswordless(
  setup: EngineSetup,
  ctx: CookieContext,
  req: NextRequest | undefined,
  options: PasswordlessStartOptions
): Promise<void> {
  const { config } = setup;
  // Checked here, before anything is sent: the engine sends a code for any value that is not
  // `link`.
  if (
    options.connection === "email" &&
    options.send !== "code" &&
    options.send !== "link"
  ) {
    throw new PasswordlessStartError(
      "bad.send",
      `send must be "code" or "link", got ${JSON.stringify(options.send)}.`
    );
  }
  const engine = await setup.getEngine();
  const { language } = options;

  await setup.errors.callEngine("passwordlessStart", () => {
    if (options.connection === "sms") {
      return engine.startPasswordless(
        { connection: "sms", phoneNumber: options.phoneNumber, language },
        ctx
      );
    }
    if (options.send !== "link") {
      return engine.startPasswordless(
        { connection: "email", email: options.email, send: "code", language },
        ctx
      );
    }
    const appBaseUrl = resolveAppBaseUrl(config.appBaseUrl, req);
    return engine.startPasswordless(
      {
        connection: "email",
        email: options.email,
        send: "link",
        redirectUri: createRouteUrl(
          config.routes.callback,
          appBaseUrl
        ).toString(),
        authParams: Object.fromEntries(
          mergeAuthorizationParamsIntoSearchParams(
            config.authorizationParameters,
            callerAuthParams(options.authParams),
            MAGIC_LINK_EXCLUDED_PARAMS
          )
        ),
        language
      },
      ctx
    );
  });
}

/**
 * The caller's `authParams` for a magic link, without the parameters the SDK takes from the
 * configuration. The reserved ones (`client_id`, `state`, ...) are dropped when merging.
 */
function callerAuthParams(
  authParams: Record<string, string> | undefined
): Record<string, string> | undefined {
  if (!authParams) {
    return undefined;
  }
  return Object.fromEntries(
    Object.entries(authParams).filter(
      ([key]) => !MAGIC_LINK_CONFIGURED_ONLY_PARAMS.includes(key)
    )
  );
}

// A passwordless login whose response has no ID token is refused with this error.
const noIdTokenError = () =>
  new PasswordlessVerifyError(
    "missing_id_token",
    "No id_token in passwordless verify response. Ensure 'openid' scope is requested."
  );

/**
 * Exchanges an email or SMS code for tokens. The engine sends the grant with the login scope and
 * the configured audience, builds the session and saves it; our `beforeSessionSaved` runs on it.
 * MFA required: `MfaRequiredError`, its token sealed with that audience and scope.
 */
export async function verifyPasswordless(
  setup: EngineSetup,
  ctx: CookieContext,
  options: PasswordlessVerifyOptions
): Promise<void> {
  const { config } = setup;
  const requestOptions = await getDpopRequestOptions(config);
  const hook = createLoginHook(setup, { missingIdToken: noIdTokenError });
  try {
    const engine = await setup.getEngine();
    await engine.completePasswordless(
      options.connection === "sms"
        ? {
            connection: "sms",
            phoneNumber: options.phoneNumber,
            verificationCode: options.verificationCode
          }
        : {
            connection: "email",
            email: options.email,
            verificationCode: options.verificationCode
          },
      ctx,
      requestOptions,
      { beforeSessionSaved: hook.beforeSessionSaved }
    );
  } catch (e) {
    // `beforeSessionSaved` errors reach the app as thrown; nothing was saved.
    if (hook.failed) {
      throw e;
    }
    throw await setup.errors.toSdkError(e, "passwordlessVerify", {
      audience: config.authorizationParameters.audience ?? "",
      scope: config.loginScope,
      origin: "login"
    });
  }
}

/**
 * An OTP challenge for a database connection user. The engine sends the request (`phoneNumber`
 * picks the phone challenge); nothing is saved.
 */
export async function challengeDbConnection(
  setup: EngineSetup,
  ctx: CookieContext,
  options:
    PasswordlessDbChallengeEmailOptions | PasswordlessDbChallengePhoneOptions
): Promise<PasswordlessDbChallenge> {
  const engine = await setup.getEngine();
  const { authSession } = await setup.errors.callEngine(
    "passwordlessDbChallenge",
    () => engine.challengePasswordlessDbConnection(options, ctx)
  );
  return { authSession };
}

/**
 * Exchanges a database connection `authSession` and OTP for tokens. The engine sends the grant
 * with the login scope and the configured audience, builds the session and saves it; our
 * `beforeSessionSaved` runs on it. MFA required: `MfaRequiredError`, sealed with the same two.
 */
export async function loginWithDbOtp(
  setup: EngineSetup,
  ctx: CookieContext,
  options: PasswordlessDbGetTokenOptions
): Promise<void> {
  const { config } = setup;
  const audience = config.authorizationParameters.audience ?? undefined;
  const requestOptions = await getDpopRequestOptions(config);
  const hook = createLoginHook(setup, { missingIdToken: noIdTokenError });
  try {
    const engine = await setup.getEngine();
    await engine.completePasswordlessDbConnection(
      {
        authSession: options.authSession,
        otp: options.otp,
        scope: config.loginScope,
        ...(audience && { audience })
      },
      ctx,
      requestOptions,
      { beforeSessionSaved: hook.beforeSessionSaved }
    );
  } catch (e) {
    // `beforeSessionSaved` errors reach the app as thrown; nothing was saved.
    if (hook.failed) {
      throw e;
    }
    throw await setup.errors.toSdkError(e, "passwordlessDbGetToken", {
      audience: audience ?? "",
      scope: config.loginScope,
      origin: "login"
    });
  }
}
