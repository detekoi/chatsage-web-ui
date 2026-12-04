/**
 * Error handling utilities
 * Provides safe error responses and redirects
 */

import { Response } from "express";
import { FRONTEND_URL_CONFIG } from "@/config/constants";
import { logger } from "@/config/logger";
import { PLATFORM_ALTSTREAM, PLATFORM_TWITCH, platformOf } from "./platform";

/**
 * Redirects to frontend error page with error details
 * @param res - Express response object
 * @param errorCode - Error code for categorization
 * @param errorMessage - User-friendly error message
 * @param twitchQueryState - Optional Twitch OAuth state for redirect preservation.
 *   Since state binding landed this is an opaque nonce and carries no redirect;
 *   the parameter stays for older callers that still pass a JSON state.
 * @param frontendRedirect - Redirect recovered from the server-set state cookie.
 *   Takes precedence over anything parsed out of `twitchQueryState`.
 */
export function redirectToFrontendWithError(
  res: Response,
  errorCode: string,
  errorMessage: string,
  twitchQueryState?: string | null,
  frontendRedirect?: string | null,
) {
  let errorUrl: URL;

  try {
    errorUrl = new URL("/auth-error.html", FRONTEND_URL_CONFIG);
    errorUrl.searchParams.set("error", errorCode);
    errorUrl.searchParams.set("error_description", errorMessage);

    if (frontendRedirect) {
      errorUrl.searchParams.set("frontendRedirect", frontendRedirect);
    } else if (twitchQueryState) {
      try {
        const parsedState = JSON.parse(twitchQueryState);
        if (parsedState.frontendRedirect) {
          errorUrl.searchParams.set("frontendRedirect", parsedState.frontendRedirect);
        }
      } catch {
        // Ignore parse error
      }
    }
  } catch (urlError) {
    logger.error("Error constructing error redirect URL", {
      error: (urlError as Error).message,
    });
    return res.status(500).send("Authentication failed and unable to construct error redirect.");
  }

  logger.error(`Redirecting to error page: ${errorUrl.toString()}`, {
    errorCode,
    errorMessage,
  });

  return res.redirect(errorUrl.toString());
}

/**
 * Sanitizes error details for client response
 * Prevents exposing internal error details in production
 * @param error - The error object
 * @param defaultMessage - Default user-friendly message
 * @returns Sanitized error message
 */
export function sanitizeErrorMessage(error: unknown, defaultMessage: string): string {
  // In production, never expose internal error details
  if (process.env.NODE_ENV === "production") {
    return defaultMessage;
  }

  // In development, provide more details for debugging
  return (error as Error)?.message || defaultMessage;
}

/**
 * Handles API errors with consistent response format
 * @param res - Express response object
 * @param error - The error object
 * @param defaultMessage - Default user-friendly message
 * @param statusCode - HTTP status code (default: 500)
 */
export function handleApiError(
  res: Response,
  error: unknown,
  defaultMessage: string,
  statusCode = 500,
) {
  const message = sanitizeErrorMessage(error, defaultMessage);

  logger.error("API error", {
    message,
    error: (error as Error)?.message,
    stack: (error as Error)?.stack,
    statusCode,
  });

  res.status(statusCode).json({
    success: false,
    message,
  });
}

/**
 * Determines if an error indicates a need for re-authentication
 * @param error - The error object or message
 * @returns True if user needs to re-authenticate
 */
export function needsReAuth(error: unknown): boolean {
  const errorMessage = typeof error === "string" ? error : (error as Error)?.message || "";

  return (
    errorMessage.includes("re-authenticate") ||
    errorMessage.includes("Refresh token not available") ||
    errorMessage.includes("User not found") ||
    errorMessage.includes("invalid") ||
    errorMessage.includes("expired")
  );
}

/**
 * Custom error class for authentication errors
 */
export class AuthError extends Error {
  constructor(message: string, public statusCode: number = 401) {
    super(message);
    this.name = "AuthError";
  }
}

/**
 * Thrown when Twitch-only code is handed a non-Twitch identity. Routes answer
 * this before it can happen; this is the backstop inside the service layer, so
 * an "as:" ID can never reach a Twitch call or a Twitch token document.
 */
export class PlatformUnsupportedError extends AuthError {
  public readonly code = "platform_unsupported";

  constructor(message = "This action is only available for Twitch channels") {
    super(message, 403);
    this.name = "PlatformUnsupportedError";
  }
}

/**
 * Backstop for Twitch-only code.
 * @param userId - The ID about to be used with Twitch
 * @throws PlatformUnsupportedError when the ID belongs to another platform
 */
export function assertTwitchId(userId: unknown): void {
  if (platformOf(userId) !== PLATFORM_TWITCH) {
    throw new PlatformUnsupportedError();
  }
}

/**
 * Backstop for AltStream-only code: refuses an ID that is not an "as:" ID.
 * @param userId - The ID about to be used with AltStream
 * @throws PlatformUnsupportedError when the ID belongs to another platform
 */
export function assertAltstreamId(userId: unknown): void {
  if (platformOf(userId) !== PLATFORM_ALTSTREAM) {
    throw new PlatformUnsupportedError("This action is only available for AltStream channels");
  }
}

/**
 * Custom error class for validation errors
 */
export class ValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ValidationError";
  }
}

/**
 * Custom error class for Twitch API errors
 */
export class TwitchApiError extends Error {
  constructor(message: string, public statusCode?: number, public twitchError?: unknown) {
    super(message);
    this.name = "TwitchApiError";
  }
}
