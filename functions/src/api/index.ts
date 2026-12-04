/**
 * API module
 * Combines all API routers
 */

import { Router } from "express";
import { authenticateApiRequest } from "@/auth/jwt.middleware";
import {
  apiLimiter,
  personaWriteLimiter,
  aiPromptWriteLimiter,
  checkinWriteLimiter,
  previewLimiter,
  requireFirestore,
} from "@/config/middleware";
import botRouter from "./bot.router";
import commandsRouter from "./commands.router";
import autoChatRouter from "./autoChat.router";
import authStatusRouter from "./authStatus.router";
import customCommandsRouter from "./customCommands.router";
import checkinRouter from "./checkin.router";
import timersRouter from "./timers.router";
import personaRouter from "./persona.router";
import languageRouter from "./language.router";
import gamesRouter from "./games.router";
import timedGamesRouter from "./timedGames.router";
import responseStyleRouter from "./responseStyle.router";
import previewRouter from "./preview.router";
import importRouter from "./import.router";

const router = Router();

// Apply middleware to all API routes
router.use(apiLimiter);
router.use(requireFirestore);
router.use(authenticateApiRequest);

// Mount routers
router.use("/bot", botRouter);
router.use("/commands", commandsRouter);
router.use("/auto-chat", autoChatRouter);
router.use("/language", languageRouter);
router.use("/games", gamesRouter);
router.use("/timed-games", timedGamesRouter);
router.use("/response-style", responseStyleRouter);
router.use("/auth", authStatusRouter);
router.use("/import", importRouter);
router.use("/custom-commands", aiPromptWriteLimiter, customCommandsRouter);
router.use("/checkin", checkinWriteLimiter, checkinRouter);
router.use("/timers", aiPromptWriteLimiter, timersRouter);
// Routers whose writes run an LLM safety check get a tighter, per-user limit on
// top of apiLimiter. It must sit after authenticateApiRequest so req.user exists.
router.use("/persona", personaWriteLimiter, personaRouter);
// Preview proxies to the bot for a live inference; every call is an LLM spend.
router.use("/preview", previewLimiter, previewRouter);

export default router;
