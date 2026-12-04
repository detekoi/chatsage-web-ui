/**
 * Auth-provider seam.
 *
 * A provider turns a platform credential (a Twitch OAuth code, an AltStream bot
 * token) into a verified identity. Everything after that is the same for every
 * platform and lives here: the allow-list document, the managedChannels fields
 * that name the platform, and the session token. A new platform adds a
 * provider and registers it in ./providers; it does not touch session issuing.
 *
 * Contract for `verify`: resolve with the identity, or throw. It must not
 * create a session, write to managedChannels, or consult the allow-list; the
 * caller does those, in that order, after `verify` succeeds.
 */

import { Firestore, DocumentReference } from "@google-cloud/firestore";
import { CHANNELS_COLLECTION } from "@/config/constants";
import { Platform } from "@/utils/platform";
import { createSessionToken } from "./jwt.middleware";

/** What every provider proves about a user. */
export interface VerifiedIdentity {
  platform: Platform;
  /** Bare Twitch ID, or "as:<id>" for AltStream. This is also the managedChannels document ID. */
  userId: string;
  /** Bare login on the user's own platform. */
  userLogin: string;
  displayName: string;
  email?: string | null;
}

export interface AuthProvider<
  TCredential = unknown,
  TIdentity extends VerifiedIdentity = VerifiedIdentity,
> {
  readonly platform: Platform;
  /** Checks the credential with the platform and returns who it belongs to. Throws when it cannot. */
  verify(credential: TCredential): Promise<TIdentity>;
}

/** The managedChannels document for a verified identity. The allow-list is "this document exists". */
export function managedChannelRef(db: Firestore, identity: Pick<VerifiedIdentity, "userId">): DocumentReference {
  return db.collection(CHANNELS_COLLECTION).doc(identity.userId);
}

/** Signs the session token for a verified identity. */
export function issueSessionToken(identity: VerifiedIdentity, expiresIn?: string): string {
  const user = {
    login: identity.userLogin,
    userId: identity.userId,
    platform: identity.platform,
    displayName: identity.displayName,
    email: identity.email,
  };
  return expiresIn ? createSessionToken(user, expiresIn) : createSessionToken(user);
}

/** Why a provider refused a credential. The sign-in route maps each code to a status and a message. */
export type AuthFailureCode =
  | "malformed_token"
  | "token_not_found"
  | "token_revoked"
  | "token_not_owner"
  | "invalid_channel"
  | "altstream_unavailable"
  | "altstream_rate_limited";

export class AuthProviderError extends Error {
  constructor(public readonly code: AuthFailureCode, public readonly statusCode: number) {
    super(`Credential refused: ${code}`);
    this.name = "AuthProviderError";
  }
}
