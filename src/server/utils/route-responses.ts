import { NextResponse } from "next/server.js";

import { MfaRequiredError, PoppyError, SdkError } from "../../errors/index.js";
import { addCacheControlHeadersForSession } from "./cache-control.js";

/**
 * JSON answers shared by the SDK routes.
 */

/**
 * 500 `server_error`, without details.
 */
export function serverError(): NextResponse {
  return NextResponse.json(
    { error: "server_error", error_description: "Internal server error" },
    { status: 500 }
  );
}

/**
 * A login that Poppy refused: 403 with its code and message, not cached. `undefined` for any other
 * error. The message holds no claim value, so it is safe to show.
 */
export function poppyRefusalResponse(e: unknown): NextResponse | undefined {
  if (!(e instanceof PoppyError)) {
    return undefined;
  }
  const res = NextResponse.json(
    { error: e.code, error_description: e.message },
    { status: 403 }
  );
  addCacheControlHeadersForSession(res);
  return res;
}

/**
 * Any other SDK error: 400 with its code and message, except a login Poppy refused (403, see
 * {@link poppyRefusalResponse}). Anything else (an app hook error included): {@link serverError}.
 */
export function otherErrorResponse(e: unknown): NextResponse {
  const refusal = poppyRefusalResponse(e);
  if (refusal) {
    return refusal;
  }
  if (e instanceof SdkError) {
    return NextResponse.json(
      { error: e.code, error_description: e.message },
      { status: 400 }
    );
  }
  return serverError();
}

/**
 * MFA required: 403 with the error's body (the encrypted `mfa_token` included), not cached.
 */
export function mfaRequiredResponse(e: MfaRequiredError): NextResponse {
  const res = NextResponse.json(e.toJSON(), { status: 403 });
  addCacheControlHeadersForSession(res);
  return res;
}
