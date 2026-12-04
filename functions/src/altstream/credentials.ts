/**
 * The AltStream bot token for a channel, kept at users/{as:id}/private/altstream. The chatbot
 * reads the same document. Client access to Firestore is denied outright by firestore.rules.
 *
 * Fields: botToken, botName, tokenId, tokenPrefix, verifiedAt.
 */

import type { Firestore } from "@google-cloud/firestore";
import { FieldValue } from "@/config/database";
import { assertAltstreamId } from "@/utils/errors";

const USERS_COLLECTION = "users";
const PRIVATE_SUBCOLLECTION = "private";
const ALTSTREAM_DOC_ID = "altstream";

export interface AltstreamCredential {
  botToken: string;
  botName: string | null;
  tokenId: string;
  tokenPrefix: string | null;
}

export function getAltstreamCredentialRef(db: Firestore, userId: string) {
  assertAltstreamId(userId);
  return db
    .collection(USERS_COLLECTION)
    .doc(userId)
    .collection(PRIVATE_SUBCOLLECTION)
    .doc(ALTSTREAM_DOC_ID);
}

export async function storeAltstreamCredential(
  db: Firestore,
  userId: string,
  credential: AltstreamCredential,
): Promise<void> {
  await getAltstreamCredentialRef(db, userId).set({
    botToken: credential.botToken,
    botName: credential.botName,
    tokenId: credential.tokenId,
    tokenPrefix: credential.tokenPrefix,
    verifiedAt: FieldValue.serverTimestamp(),
  });
}

/** The stored credential, or null when there is none. */
export async function getAltstreamCredential(db: Firestore, userId: string): Promise<AltstreamCredential | null> {
  const snap = await getAltstreamCredentialRef(db, userId).get();
  const data = snap.exists ? snap.data() : null;
  if (!data || typeof data.botToken !== "string" || !data.botToken) return null;
  return {
    botToken: data.botToken,
    botName: typeof data.botName === "string" ? data.botName : null,
    tokenId: typeof data.tokenId === "string" ? data.tokenId : "",
    tokenPrefix: typeof data.tokenPrefix === "string" ? data.tokenPrefix : null,
  };
}
