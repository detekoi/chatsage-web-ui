/**
 * JWT authentication middleware
 * Verifies and decodes JWT tokens for API requests
 */

import { Request, Response, NextFunction } from "express";
import jwt from "jsonwebtoken";
import { JWT_SECRET } from "@/config/constants";
import { sanitizeLogin } from "@/utils/validation";
import { Platform, PLATFORM_TWITCH, PLATFORM_ALTSTREAM, isPlatform, isUserIdFor } from "@/utils/platform";
import { logger } from "@/config/logger";
import { tr } from "@/i18n";

/**
 * Extended request type with authenticated user
 */
export interface AuthenticatedRequest extends Request {
  user: {
    /** Bare login on the user's own platform. */
    login: string;
    /** Bare Twitch ID, or "as:<id>" for an AltStream session. */
    userId: string;
    /** Which platform the session belongs to. A token with no claim is Twitch. */
    platform: Platform;
    displayName: string;
    email: string | null;
  };
}

/**
 * JWT payload structure
 */
interface JwtPayload {
  login: string;
  userId: string;
  /** Absent means Twitch, so every token issued before AltStream support keeps working. */
  platform?: Platform;
  displayName: string;
  email?: string | null;
}

/**
 * Middleware to authenticate API requests using JWT
 * Verifies the Bearer token in Authorization header
 */
export function authenticateApiRequest(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;

  if (!token) {
    logger.warn("Missing authorization token", {
      path: req.path,
      method: req.method,
    });
    res.status(401).json({
      success: false,
      message: tr(req, "api.auth.MissingToken", {}, "Unauthorized: Missing token"),
    });
    return;
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ["HS256"] }) as JwtPayload;

    // Validate required fields
    if (!decoded.login || !decoded.userId) {
      throw new Error("Invalid token payload: missing required fields");
    }

    // No claim means Twitch. An unknown claim is refused, and so is a claim
    // that disagrees with the shape of the ID, so a session can never be read
    // as another platform's channel.
    const platform: Platform = decoded.platform === undefined ? PLATFORM_TWITCH : decoded.platform;
    if (!isPlatform(platform)) {
      throw new Error("Invalid token payload: unknown platform");
    }
    if (!isUserIdFor(platform, decoded.userId)) {
      throw new Error("Invalid token payload: user ID does not match platform");
    }

    // Attach user to request
    (req as AuthenticatedRequest).user = {
      login: sanitizeLogin(platform, decoded.login),
      userId: decoded.userId,
      platform,
      displayName: decoded.displayName,
      email: decoded.email || null,
    };

    logger.debug("User authenticated via JWT", {
      login: (req as AuthenticatedRequest).user.login,
      userId: (req as AuthenticatedRequest).user.userId,
      platform,
    });

    next();
  } catch (err) {
    logger.error("JWT verification failed", {
      error: (err as Error).message,
      path: req.path,
    });

    res.status(401).json({
      success: false,
      message: tr(req, "api.auth.InvalidToken", {}, "Unauthorized: Invalid token"),
    });
    return;
  }
}

/**
 * Creates a JWT session token for a user
 * @param user - User information
 * @param expiresIn - Token expiration (default: 7 days)
 * @returns Signed JWT token
 */
export function createSessionToken(
  user: {
    login: string;
    userId: string;
    /** Omit for Twitch. Only a non-Twitch session carries the claim. */
    platform?: Platform;
    displayName: string;
    email?: string | null;
  },
  expiresIn = "7d",
): string {
  const payload: JwtPayload = {
    login: user.login,
    userId: user.userId,
    displayName: user.displayName,
    email: user.email || null,
  };
  // A Twitch token keeps exactly the payload it always had.
  if (user.platform === PLATFORM_ALTSTREAM) {
    payload.platform = user.platform;
  }

  return jwt.sign(payload, JWT_SECRET, { algorithm: "HS256", expiresIn } as jwt.SignOptions);
}
