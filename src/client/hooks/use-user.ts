"use client";

import useSWR from "swr";

import type { User } from "../../types/index.js";
import { normalizeWithBasePath } from "../../utils/pathUtils.js";

/**
 * Options for the useUser hook.
 *
 * @category Session
 */
export type UseUserOptions = {
  /**
   * Custom route for the profile endpoint.
   * Useful for multi-tenant applications where different tenants require different route configurations.
   * If not specified, falls back to the NEXT_PUBLIC_PROFILE_ROUTE environment variable or "/auth/profile".
   *
   * @example '/tenant-a/auth/profile'
   */
  route?: string;
};

/**
 * React hook that fetches the logged-in user from the profile route. Returns
 * `user`, `isLoading`, `error` and `invalidate()` to refetch.
 *
 * @param options - Optional settings, such as a custom `route` for the profile endpoint.
 * @returns An object with `user` (the logged-in user, `null` when there is none or the request failed, `undefined` until the first response when no cached or `Auth0Provider`-seeded user is available), `isLoading`, `error` and `invalidate()` which refetches the user.
 *
 * @category Getting Started
 */
export function useUser(options: UseUserOptions = {}) {
  const { data, error, isLoading, mutate } = useSWR<User, Error, string>(
    normalizeWithBasePath(
      options.route || process.env.NEXT_PUBLIC_PROFILE_ROUTE || "/auth/profile"
    ),
    (...args) =>
      fetch(...args).then((res) => {
        if (!res.ok) {
          throw new Error("Unauthorized");
        }

        if (res.status === 204) {
          return null;
        }

        return res.json();
      })
  );

  if (error) {
    return {
      user: null,
      isLoading: false,
      error,
      invalidate: () => mutate()
    };
  }

  if (data) {
    return {
      user: data,
      isLoading: false,
      error: null,
      invalidate: () => mutate()
    };
  }

  return {
    user: data,
    isLoading,
    error,
    invalidate: () => mutate()
  };
}
