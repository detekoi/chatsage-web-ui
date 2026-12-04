/**
 * AltStream branch of the Daily Check-In.
 *
 * AltStream has no API to create a reward, so the streamer makes one in AltStream and picks it
 * here. Nothing is created or deleted on the platform. The config lives where the Twitch one does,
 * customCommands/{as:id}/checkinConfig/settings, with these fields:
 *
 *   enabled, altstreamRewardId, altstreamRewardName, responseTemplate, useAi, aiPrompt, updatedAt
 *
 * (No `rewardId`, `title` or `cost`: the reward's name and price belong to AltStream.)
 *
 *   GET /api/checkin/rewards  the channel's rewards, read from AltStream (public endpoint)
 *   PUT /api/checkin          save the settings and the chosen reward
 */

import { Response } from "express";
import { getDb, FieldValue } from "@/config/database";
import { CUSTOM_COMMANDS_COLLECTION } from "@/config/constants";
import { logger } from "@/config/logger";
import { tr } from "@/i18n";
import { AuthenticatedRequest } from "@/auth/jwt.middleware";
import { channelDocKey } from "@/utils/channelKey";
import { screenPromptField } from "@/utils/promptSafety";
import { AltstreamApiError, listChannelRewards } from "@/altstream/client";

const REWARD_ID_PATTERN = /^[A-Za-z0-9_-]{1,100}$/;
const MAX_REWARD_NAME_LENGTH = 100;

function configRef(key: string) {
  return getDb().collection(CUSTOM_COMMANDS_COLLECTION).doc(key).collection("checkinConfig").doc("settings");
}

function altstreamUnavailable(req: AuthenticatedRequest, res: Response, error: AltstreamApiError) {
  const busy = error.kind === "rate_limited";
  return res.status(busy ? 503 : 502).json({
    success: false,
    code: busy ? "altstream_rate_limited" : "altstream_unavailable",
    message: busy ?
      tr(req, "api.auth.AltstreamBusy", {}, "AltStream is busy. Wait one minute, then try again.") :
      tr(req, "api.auth.AltstreamUnavailable", {}, "AltStream did not answer. Wait one minute, then try again."),
  });
}

export async function listAltstreamRewards(req: AuthenticatedRequest, res: Response) {
  try {
    const rewards = await listChannelRewards(req.user.login);
    return res.json({ success: true, rewards });
  } catch (error) {
    if (error instanceof AltstreamApiError) {
      logger.warn("Could not list AltStream rewards", { channel: req.user.login, kind: error.kind });
      return altstreamUnavailable(req, res, error);
    }
    logger.error("Error listing AltStream rewards", { channel: req.user.login, error: (error as Error).message });
    return res.status(500).json({
      success: false,
      message: tr(req, "api.checkin.FailedLoadRewards", {}, "Failed to load your AltStream rewards"),
    });
  }
}

export async function saveAltstreamCheckin(req: AuthenticatedRequest, res: Response) {
  const channelLogin = req.user.login;
  const key = channelDocKey(req.user);
  const log = logger.child({ endpoint: "PUT /api/checkin", channelLogin });

  try {
    const { enabled, responseTemplate, useAi, aiPrompt, altstreamRewardId } = req.body || {};

    if (responseTemplate && typeof responseTemplate === "string" && responseTemplate.length > 500) {
      return res.status(400).json({ success: false, message: tr(req, "api.checkin.ResponseTemplateMust500", {}, "Response template must be 500 characters or fewer") });
    }
    if (aiPrompt && typeof aiPrompt === "string" && aiPrompt.length > 500) {
      return res.status(400).json({ success: false, message: tr(req, "api.checkin.AiPromptMust500", {}, "AI prompt must be 500 characters or fewer") });
    }

    let rewardId: string | null = null;
    if (altstreamRewardId !== undefined && altstreamRewardId !== null && altstreamRewardId !== "") {
      if (typeof altstreamRewardId !== "string" || !REWARD_ID_PATTERN.test(altstreamRewardId)) {
        return res.status(400).json({
          success: false,
          code: "invalid_reward",
          message: tr(req, "api.checkin.InvalidAltstreamReward", {}, "Choose one of your AltStream rewards."),
        });
      }
      rewardId = altstreamRewardId;
    }

    if (enabled && !rewardId) {
      return res.status(400).json({
        success: false,
        code: "reward_required",
        message: tr(req, "api.checkin.ChooseAltstreamReward", {}, "Choose the AltStream reward that viewers redeem to check in."),
      });
    }

    // The AI prompt is broadcaster-authored text that goes to the LLM: screen it before saving,
    // exactly as the Twitch path does.
    if (useAi && aiPrompt && typeof aiPrompt === "string" && aiPrompt.trim()) {
      const rejection = await screenPromptField(req, aiPrompt.trim(), "checkin");
      if (rejection) return res.status(rejection.status).json(rejection.body);
    }

    // The reward must be one of this channel's. Name and cost come from AltStream, not the browser.
    let rewardName: string | null = null;
    if (rewardId) {
      try {
        const rewards = await listChannelRewards(channelLogin);
        const match = rewards.find((reward) => reward.id === rewardId);
        if (!match) {
          return res.status(400).json({
            success: false,
            code: "reward_not_found",
            message: tr(req, "api.checkin.AltstreamRewardNotFound", {}, "AltStream does not list that reward for your channel. Refresh the list and choose again."),
          });
        }
        rewardName = match.name.slice(0, MAX_REWARD_NAME_LENGTH);
      } catch (error) {
        if (error instanceof AltstreamApiError) {
          log.warn("Could not check the AltStream reward", { kind: error.kind });
          return altstreamUnavailable(req, res, error);
        }
        throw error;
      }
    }

    const configData: Record<string, unknown> = {
      enabled: !!enabled,
      altstreamRewardId: rewardId,
      altstreamRewardName: rewardName,
      responseTemplate: responseTemplate || "",
      useAi: !!useAi,
      aiPrompt: aiPrompt || "",
      updatedAt: FieldValue.serverTimestamp(),
    };

    await configRef(key).set(configData, { merge: true });
    log.info("AltStream check-in config saved", { enabled: !!enabled, rewardId });

    return res.json({
      success: true,
      config: configData,
      message: enabled ?
        tr(req, "api.checkin.DailyCheckEnabled", {}, "Daily Check-In enabled!") :
        tr(req, "api.checkin.SettingsSaved", {}, "Check-in settings saved"),
    });
  } catch (error) {
    log.error("Error in PUT /api/checkin (AltStream)", { error: (error as Error).message });
    return res.status(500).json({
      success: false,
      message: tr(req, "api.checkin.FailedSaveCheckConfiguration", {}, "Failed to save check-in configuration"),
    });
  }
}
