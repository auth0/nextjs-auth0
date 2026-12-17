import { NextRequest, NextResponse } from "next/server.js";

import { InvalidRequestError } from "../../errors/index.js";
import type { StartInteractiveLoginOptions } from "../../types/index.js";
import { resolveAppBaseUrl } from "../../utils/app-base-url.js";
import { parseNonNegativeIntegerParam } from "../../utils/authorization-params-helpers.js";
import { startLogin } from "../auth/start-login.js";
import type { EngineSetup } from "../engine/create-engine.js";
import {
  isPoppyEnabled,
  parsePoppyLoginInitiation
} from "../poppy/poppy-operations.js";

/**
 * Route: GET /auth/login. The query is the login options: `returnTo`, `challengeMode`, and every
 * other key is an authorization parameter.
 */
export async function handleLogin(
  req: NextRequest,
  setup: EngineSetup
): Promise<NextResponse> {
  const searchParams = Object.fromEntries(req.nextUrl.searchParams.entries());

  // The challenge mode is ours, not an authorization parameter.
  const queryChallengeMode = searchParams.challengeMode;
  delete searchParams.challengeMode;

  if (
    queryChallengeMode &&
    queryChallengeMode !== "popup" &&
    queryChallengeMode !== "redirect"
  ) {
    return new NextResponse(
      `Invalid challengeMode query param: ${queryChallengeMode}. Expected 'redirect', 'popup', or omit.`,
      { status: 400 }
    );
  }

  // The popup callback returns a page for the opener window, which an Enterprise Connect app never
  // gets: its own session cookie is set by `onCallback`.
  if (
    setup.config.options.enterpriseConnect &&
    queryChallengeMode === "popup"
  ) {
    return new NextResponse(
      "challengeMode=popup is not supported in Enterprise Connect mode.",
      { status: 400 }
    );
  }

  if (
    searchParams.max_age !== undefined &&
    parseNonNegativeIntegerParam("max_age", searchParams.max_age) === null
  ) {
    return new NextResponse(
      `Invalid max_age query param: "${searchParams.max_age}". Must be a non-negative integer.`,
      { status: 400 }
    );
  }

  // Auth0's browser join can send `iss` and `target_link_uri`. Neither is an authorization
  // parameter: they are taken out, and the join lands on `target_link_uri` when it is on this
  // app's origin. An `iss` that is not the issuer this app uses is refused.
  let poppyJoin:
    Awaited<ReturnType<typeof parsePoppyLoginInitiation>> | undefined;
  if (isPoppyEnabled(setup)) {
    try {
      poppyJoin = await parsePoppyLoginInitiation(setup, req.nextUrl, {
        appOrigin: new URL(
          (setup.config.authorizationParameters.redirect_uri as
            string | undefined) ||
            resolveAppBaseUrl(setup.config.appBaseUrl, req)
        ).origin
      });
    } catch (e) {
      if (e instanceof InvalidRequestError) {
        return new NextResponse(e.message, { status: 400 });
      }
      throw e;
    }
    delete searchParams.iss;
    delete searchParams.target_link_uri;
  }

  // `returnTo` is not an authorization parameter.
  const { returnTo, ...authorizationParameters } = searchParams;

  const options: StartInteractiveLoginOptions = {
    authorizationParameters,
    returnTo: poppyJoin?.returnTo ?? returnTo,
    challengeMode: queryChallengeMode as "redirect" | "popup" | undefined
  };
  return startLogin(setup, options, req);
}
