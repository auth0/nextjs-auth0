/**
 * Base class of the errors thrown by the SDK. Every error has a `code` that identifies it.
 *
 * @category Errors
 */
export abstract class SdkError extends Error {
  public abstract code: string;
}
