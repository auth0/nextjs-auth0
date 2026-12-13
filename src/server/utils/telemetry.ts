import packageJson from "../../../package.json" with { type: "json" };

/**
 * The SDK name and version that Auth0 receives in the `User-Agent` and `Auth0-Client` headers.
 */
export const SDK_NAME = "nextjs-auth0";
export const SDK_VERSION: string = packageJson.version;

/**
 * Telemetry is sent unless `enableTelemetry` is `false`.
 */
export function isTelemetryEnabled(options: {
  enableTelemetry?: boolean;
}): boolean {
  return options.enableTelemetry ?? true;
}
