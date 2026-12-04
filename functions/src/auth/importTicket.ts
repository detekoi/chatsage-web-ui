/**
 * The ticket that starts the Twitch import round trip.
 *
 * The browser starts the Twitch login with a plain navigation, which cannot carry the session in
 * an Authorization header. So the signed-in AltStream session first asks the API for a ticket
 * (POST /api/import/twitch/start), and the navigation to /auth/twitch?intent=import carries it.
 * The ticket is a short JWT that names the AltStream user. It is signed with a key derived from
 * the session secret and carries its own `purpose`, so it can never be used as a session token and
 * a session token can never be used as a ticket.
 */

import jwt from "jsonwebtoken";
import { JWT_SECRET } from "@/config/constants";
import { isAltstreamUserId } from "@/utils/platform";

const PURPOSE = "twitch-import";
const TTL = "10m";

const signingKey = () => `${JWT_SECRET}:${PURPOSE}`;

export function createImportTicket(altstreamUserId: string): string {
  return jwt.sign({ purpose: PURPOSE, sub: altstreamUserId }, signingKey(), { algorithm: "HS256", expiresIn: TTL });
}

/** The AltStream user ID in the ticket, or null when the ticket is bad, expired or not an import ticket. */
export function readImportTicket(ticket: unknown): string | null {
  if (typeof ticket !== "string" || !ticket) return null;
  try {
    const decoded = jwt.verify(ticket, signingKey(), { algorithms: ["HS256"] }) as { purpose?: string; sub?: string };
    if (decoded.purpose !== PURPOSE || !isAltstreamUserId(decoded.sub)) return null;
    return decoded.sub as string;
  } catch {
    return null;
  }
}
