import type { NextRequest } from "next/server.js";
import * as oauth from "oauth4webapi";

import {
  AccessTokenError,
  AccessTokenErrorCode,
  DPoPError,
  DPoPErrorCode
} from "../../errors/index.js";
import type { DpopKeyPair, DpopOptions } from "../../types/dpop.js";
import type { TokenSet } from "../../types/index.js";
import { MISSING_SESSION_MESSAGE } from "../../utils/constants.js";
import { isRequest } from "../../utils/request.js";
import { retrieveAccessToken, type AccessToken } from "../auth/access-token.js";
import { getSession } from "../auth/session.js";
import { getDpopConfig } from "../dpop/dpop-key-pair.js";
import { withCallContext } from "../engine/adapters/call-context.js";
import type { EngineSetup } from "../engine/create-engine.js";
import { withHttpTimeout } from "../engine/http-timeout.js";
import type { EngineConfig } from "../engine/resolve-config.js";
import type { PagesRouterRequest } from "../types/index.js";
import { toNextRequest } from "../utils/next-compat.js";
import {
  isTelemetryEnabled,
  SDK_NAME,
  SDK_VERSION
} from "../utils/telemetry.js";
import {
  AccessTokenFactory,
  CustomFetchImpl,
  Fetcher,
  type FetcherConfig,
  type FetcherHooks
} from "./fetcher.js";

export interface CreateFetcherOptions<TOutput extends Response> {
  useDPoP?: boolean;
  getAccessToken?: AccessTokenFactory;
  baseUrl?: string;
  fetch?: CustomFetchImpl<TOutput>;
}

interface FetcherFactoryOptions<
  TOutput extends Response
> extends CreateFetcherOptions<TOutput> {
  getAccessToken: AccessTokenFactory;
  dpopHandle?: oauth.DPoPHandle;
}

/**
 * `createFetcher(req, options)`, with the token from the engine:
 * 1. no session: `missing_session` (a session for another domain throws its error)
 * 2. each `fetchWithAuth` gets its token with `retrieveAccessToken` (the engine refreshes and
 *    saves where cookies can be written; a Server Component skips the save with a dev warning)
 * 3. a `getAccessToken` passed in `options` is not used
 */
export async function createFetcher<TOutput extends Response>(
  setup: EngineSetup,
  req: PagesRouterRequest | NextRequest | Request | undefined,
  options: CreateFetcherOptions<TOutput>
): Promise<Fetcher<TOutput>> {
  if (!(await getSession(setup, req))) {
    throw new AccessTokenError(
      AccessTokenErrorCode.MISSING_SESSION,
      MISSING_SESSION_MESSAGE
    );
  }

  const input = req && isRequest(req) ? toNextRequest(req) : req;
  const getAccessToken: AccessTokenFactory = (getAccessTokenOptions) =>
    withCallContext(input, undefined, async (ctx) => {
      const result = await retrieveAccessToken(
        setup,
        ctx,
        getAccessTokenOptions || {}
      );
      if (result.error) {
        throw result.error;
      }
      return toTokenSet(result.accessToken);
    });

  return fetcherFactory(setup, { ...options, getAccessToken });
}

/**
 * Builds the fetcher, without a discovery check (the fetcher does not use the metadata).
 * DPoP on with no key pair throws `dpop_configuration_error`.
 */
export async function fetcherFactory<TOutput extends Response>(
  { config }: EngineSetup,
  options: FetcherFactoryOptions<TOutput>
): Promise<Fetcher<TOutput>> {
  const { dpopKeyPair, dpopOptions } = await getDpopConfig(config);
  const useDPoP = config.options.useDPoP ?? false;
  if (useDPoP && !dpopKeyPair) {
    throw new DPoPError(
      DPoPErrorCode.DPOP_CONFIGURATION_ERROR,
      "DPoP is enabled but no keypair is configured."
    );
  }

  const shouldUseDpop = useDPoP && (options.useDPoP ?? true);

  const fetcherConfig: FetcherConfig<TOutput> = {
    // Fetcher-scoped DPoP handle and nonce management
    dpopHandle: shouldUseDpop
      ? (options.dpopHandle ?? newDpopHandle(config, dpopKeyPair!, dpopOptions))
      : undefined,
    httpOptions: () => httpOptions(config.options),
    allowInsecureRequests: config.options.allowInsecureRequests ?? false,
    retryConfig: dpopOptions?.retry,
    // The `httpTimeout` (30 seconds unless the app sets it) on each request, the DPoP nonce retry
    // included. The global fetch is used when none is given.
    fetch: withHttpTimeout(
      options.fetch ?? (fetch as unknown as CustomFetchImpl<TOutput>),
      config.httpTimeout
    ),
    getAccessToken: options.getAccessToken,
    baseUrl: options.baseUrl
  };

  const fetcherHooks: FetcherHooks = {
    getAccessToken: options.getAccessToken,
    isDpopEnabled: () => shouldUseDpop
  };

  return new Fetcher<TOutput>(fetcherConfig, fetcherHooks);
}

/**
 * A DPoP handle with the client metadata (`clockSkew` / `clockTolerance` from the resolved DPoP
 * options).
 */
export async function createDpopHandle(
  config: EngineConfig
): Promise<oauth.DPoPHandle | undefined> {
  const { dpopKeyPair, dpopOptions } = await getDpopConfig(config);
  return config.options.useDPoP && dpopKeyPair
    ? newDpopHandle(config, dpopKeyPair, dpopOptions)
    : undefined;
}

function newDpopHandle(
  config: EngineConfig,
  keyPair: DpopKeyPair,
  dpopOptions: DpopOptions | undefined
): oauth.DPoPHandle {
  const clientMetadata: oauth.Client = { client_id: config.clientId };
  if (typeof dpopOptions?.clockSkew === "number") {
    clientMetadata[oauth.clockSkew] = dpopOptions.clockSkew;
  }
  if (typeof dpopOptions?.clockTolerance === "number") {
    clientMetadata[oauth.clockTolerance] = dpopOptions.clockTolerance;
  }
  if (config.useMtls) {
    clientMetadata.use_mtls_endpoint_aliases = true;
  }
  return oauth.DPoP(clientMetadata, keyPair);
}

/**
 * The `User-Agent` and `Auth0-Client` headers, as request options (oauth4webapi uses only the
 * signal for resource requests, so they have no effect there). Also sent on the My Account calls
 * the SDK makes itself (passkey enrollment). The time limit is not here: it is on the fetch, see
 * `fetcherFactory`.
 */
export function httpOptions(options: EngineConfig["options"]) {
  const headers = new Headers();
  if (isTelemetryEnabled(options)) {
    headers.set("User-Agent", `${SDK_NAME}/${SDK_VERSION}`);
    headers.set(
      "Auth0-Client",
      btoa(JSON.stringify({ name: SDK_NAME, version: SDK_VERSION }))
    );
  }
  return { headers };
}

/**
 * The fields the fetcher reads (`accessToken`, `token_type`), as a `TokenSet`.
 */
export function toTokenSet(accessToken: AccessToken): TokenSet {
  return {
    accessToken: accessToken.token,
    expiresAt: accessToken.expiresAt,
    scope: accessToken.scope,
    token_type: accessToken.token_type,
    audience: accessToken.audience
  };
}
