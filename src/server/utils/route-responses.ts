import { NextResponse } from "next/server.js";

import { MfaRequiredError, SdkError } from "../../errors/index.js";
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
 * Any other SDK error: 400 with its code and message. Anything else (an app hook error
 * included): {@link serverError}.
 */
export function otherErrorResponse(e: unknown): NextResponse {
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
