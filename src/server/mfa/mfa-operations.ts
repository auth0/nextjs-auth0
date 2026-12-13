import type {
  AuthenticatorResponse,
  ChallengeResponse as EngineChallengeResponse,
  EnrollmentResponse as EngineEnrollmentResponse
} from "@auth0/auth0-auth-js";

import {
  MfaNoAvailableFactorsError,
  MfaVerifyError
} from "../../errors/index.js";
import type {
  EnrollOobOptions,
  EnrollOtpOptions,
  MfaVerifyResponse,
  VerifyMfaOptions
} from "../../types/index.js";
import { MISSING_SESSION_MESSAGE } from "../../utils/constants.js";
import {
  decryptMfaToken,
  toAuth0ChallengeType
} from "../../utils/mfa-utils.js";
import { createLoginHook } from "../auth/hooks.js";
import { readSession } from "../auth/session.js";
import { getDpopRequestOptions } from "../dpop/dpop-key-pair.js";
import type { CookieContext } from "../engine/adapters/context.js";
import type { Engine, EngineSetup } from "../engine/create-engine.js";

type EngineVerifyOptions = Parameters<Engine["mfa"]["verify"]>[0];
type EngineVerifyResult = Awaited<ReturnType<Engine["mfa"]["verify"]>>;
// One of the engine's credential forms, without the token.
type EngineCredential = EngineVerifyOptions extends infer O
  ? O extends unknown
    ? Omit<O, "mfaToken">
    : never
  : never;

/**
 * The authenticators enrolled by the user. The engine sends the request; the list is then
 * filtered by the challenge types of the `mfa_requirements` sealed in the token (none: all are
 * returned).
 */
export async function listAuthenticators(
  setup: EngineSetup,
  ctx: CookieContext,
  encryptedToken: string
): Promise<AuthenticatorResponse[]> {
  const context = await decryptMfaToken(encryptedToken, setup.config.secret);
  const engine = await setup.getEngine();
  const authenticators = await setup.errors.callEngine(
    "mfaGetAuthenticators",
    () =>
      engine.mfa.listAuthenticators(
        { mfaToken: context.mfaToken },
        undefined,
        ctx
      )
  );

  const allowedTypes = new Set(
    (context.mfaRequirements?.challenge ?? []).map((c) => c.type.toLowerCase())
  );
  if (allowedTypes.size === 0) {
    return authenticators;
  }
  return authenticators.filter(
    (auth) => auth.type && allowedTypes.has(auth.type.toLowerCase())
  );
}

/**
 * Starts an MFA challenge. `challengeType` is `otp` or `oob`; factor names from
 * `mfa_requirements` (phone, email, push-notification, ...) are mapped to `oob`.
 */
export async function challengeAuthenticator(
  setup: EngineSetup,
  ctx: CookieContext,
  encryptedToken: string,
  challengeType: string,
  authenticatorId?: string
): Promise<EngineChallengeResponse> {
  const context = await decryptMfaToken(encryptedToken, setup.config.secret);

  // When mfa_requirements is present it must offer at least one challenge type.
  // When absent (e.g. webauthn grant) there is nothing to check.
  // The requested type is deliberately not compared against mfa_requirements:
  // that list holds factor names (phone, email, push-notification, ...) while
  // /mfa/challenge only accepts otp/oob. Auth0 enforces the allowed set itself.
  if (
    context.mfaRequirements?.challenge &&
    context.mfaRequirements.challenge.length === 0
  ) {
    throw new MfaNoAvailableFactorsError(
      "No MFA challenge types available in mfa_requirements"
    );
  }

  const engine = await setup.getEngine();
  return setup.errors.callEngine("mfaChallenge", () =>
    engine.mfa.challengeAuthenticator(
      {
        mfaToken: context.mfaToken,
        challengeType: toAuth0ChallengeType(
          challengeType
        ) as EngineChallengeResponse["challengeType"],
        ...(authenticatorId && { authenticatorId })
      },
      undefined,
      ctx
    )
  );
}

/**
 * Enrolls a new authenticator. The options are already in `authenticatorTypes` form.
 */
export async function enrollAuthenticator(
  setup: EngineSetup,
  ctx: CookieContext,
  encryptedToken: string,
  options:
    Omit<EnrollOtpOptions, "mfaToken"> | Omit<EnrollOobOptions, "mfaToken">
): Promise<EngineEnrollmentResponse> {
  const context = await decryptMfaToken(encryptedToken, setup.config.secret);
  const engine = await setup.getEngine();
  return setup.errors.callEngine("mfaEnroll", () =>
    engine.mfa.enrollAuthenticator(
      { ...options, mfaToken: context.mfaToken },
      undefined,
      ctx
    )
  );
}

/**
 * Verifies an MFA code. The engine sends the grant and saves the session: on a step-up the new
 * tokens are merged into it, with no session one is started. Around it, these rules:
 * 1. the audience, scope, `mergeScopes` and origin come from the sealed token and go to the
 *    engine. The audience is sent to Auth0; the scope and `mergeScopes` only key the saved token,
 *    so the `getAccessToken()` call that raised `mfa_required` finds it, as after a refresh
 * 2. a credential is `otp`, `oobCode` with `bindingCode`, or `recoveryCode`; otherwise
 *    `invalid_request`
 * 3. `checkSessionDomain` (the server method): a session stored for another domain throws, before
 *    the code is spent
 * 4. our `beforeSessionSaved` runs on the session the engine built
 * 5. chained MFA: `MfaRequiredError`, its token sealed with the same context
 */
export async function verifyMfa(
  setup: EngineSetup,
  ctx: CookieContext,
  options: VerifyMfaOptions,
  { checkSessionDomain = false }: { checkSessionDomain?: boolean } = {}
): Promise<EngineVerifyResult> {
  const { mfaToken, audience, scope, mergeScopes, origin } =
    await decryptMfaToken(options.mfaToken, setup.config.secret);
  const credential = toEngineCredential(options);

  if (checkSessionDomain) {
    const { error } = await readSession(setup, ctx);
    if (error) {
      throw new MfaVerifyError(error.code, error.message);
    }
  }

  const requestOptions = await getDpopRequestOptions(setup.config);
  // No session before and no ID token: refused, after the code is spent. The method says there is
  // no session; the route says why.
  const hook = createLoginHook(setup, {
    noIdToken: () =>
      new MfaVerifyError(
        "missing_session",
        checkSessionDomain
          ? MISSING_SESSION_MESSAGE
          : "MFA verification succeeded but no session could be established. Ensure 'openid' scope is requested."
      )
  });
  try {
    const engine = await setup.getEngine();
    return await engine.mfa.verify(
      {
        ...credential,
        mfaToken,
        ...(audience && { audience }),
        ...(scope && { scope }),
        ...(mergeScopes !== undefined && { mergeScopes }),
        ...(origin && { origin })
      } as EngineVerifyOptions,
      ctx,
      requestOptions,
      { beforeSessionSaved: hook.beforeSessionSaved }
    );
  } catch (e) {
    // `beforeSessionSaved` errors reach the app as thrown; nothing was saved.
    if (hook.failed) {
      throw e;
    }
    throw await setup.errors.toSdkError(e, "mfaVerify", {
      audience,
      scope,
      mergeScopes,
      origin
    });
  }
}

/**
 * The verify result: tokens stay in the session; only a new recovery code is returned.
 */
export function toVerifyResponse(
  result: EngineVerifyResult
): MfaVerifyResponse {
  return {
    success: true as const,
    ...(result.recoveryCode !== undefined && {
      recovery_code: result.recoveryCode
    })
  };
}

function toEngineCredential(options: VerifyMfaOptions): EngineCredential {
  if ("otp" in options && options.otp) {
    return { factorType: "otp", otp: options.otp };
  }
  if (
    "oobCode" in options &&
    "bindingCode" in options &&
    options.oobCode &&
    options.bindingCode
  ) {
    return {
      factorType: "oob",
      oobCode: options.oobCode,
      bindingCode: options.bindingCode
    };
  }
  if ("recoveryCode" in options && options.recoveryCode) {
    return { factorType: "recovery-code", recoveryCode: options.recoveryCode };
  }
  throw new MfaVerifyError(
    "invalid_request",
    "At least one verification credential required (otp, oobCode+bindingCode, or recoveryCode)"
  );
}
