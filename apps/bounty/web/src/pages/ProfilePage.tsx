import React, { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { Award, ExternalLink } from "lucide-react";
import { bountyApi } from "../api/client";
import type { PublishedDisclosure, PublicTip } from "../api/types";

interface ProfileData {
  handle: string;
  bio: string;
  links: string[];
  stats: {
    attributed_findings: number;
    attributed_tips: number;
    total_attributed_reward_fort: number;
    total_attributed_tips_fort: number;
    by_severity: Record<string, number>;
  };
  disclosures: PublishedDisclosure[];
  tips: PublicTip[];
}

export const ProfilePage: React.FC = () => {
  const { handle } = useParams<{ handle: string }>();
  const navigate = useNavigate();
  const [profile, setProfile] = useState<ProfileData | null>(null);
  const [notFound, setNotFound] = useState(false);

  useEffect(() => {
    if (!handle) return;
    setNotFound(false);
    setProfile(null);
    void bountyApi
      .getPublicProfile(handle)
      .then((res) => {
        if (res.redirect && typeof res.to_handle === "string") {
          navigate(`/r/${res.to_handle}`, { replace: true });
          return;
        }
        setProfile(res as unknown as ProfileData);
      })
      .catch(() => setNotFound(true));
  }, [handle, navigate]);

  if (notFound) {
    return (
      <div className="fs-card mx-auto max-w-lg p-8 text-center">
        <h1 className="text-[18px] font-bold">Profile not found</h1>
        <p className="mt-2 text-[13px] text-[#71717A]">
          This handle does not exist or is hidden.
        </p>
      </div>
    );
  }

  if (!profile) {
    return <div className="fs-card p-6 text-center text-[13px] text-[#71717A]">Loading...</div>;
  }

  return (
    <div className="mx-auto max-w-3xl space-y-5">
      <div className="fs-card p-6">
        <h1 className="font-mono text-[22px] font-bold">@{profile.handle}</h1>
        {profile.bio && (
          <p className="mt-2 whitespace-pre-wrap text-[13.5px] text-[#52525B] dark:text-[#A1A1AA]">
            {profile.bio}
          </p>
        )}
        {profile.links.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-3 text-[12.5px]">
            {profile.links.map((url) => (
              <a
                key={url}
                href={url}
                target="_blank"
                rel="noopener noreferrer"
                className="fs-link inline-flex items-center gap-1 font-mono"
              >
                {url.replace(/^https:\/\//, "")} <ExternalLink className="h-3 w-3" />
              </a>
            ))}
          </div>
        )}

        <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#262932] dark:bg-[#101216]">
            <div className="fs-label">Findings</div>
            <div className="mt-1 font-mono text-[18px] font-bold">
              {profile.stats.attributed_findings}
            </div>
          </div>
          <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#262932] dark:bg-[#101216]">
            <div className="fs-label">Rewards</div>
            <div className="mt-1 font-mono text-[18px] font-bold text-[#157347] dark:text-[#6EE7B7]">
              {profile.stats.total_attributed_reward_fort.toLocaleString()} FORT
            </div>
          </div>
          <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#262932] dark:bg-[#101216]">
            <div className="fs-label">Tips</div>
            <div className="mt-1 font-mono text-[18px] font-bold">
              {profile.stats.attributed_tips}
            </div>
          </div>
          <div className="rounded-lg border border-[#E5E5E0] bg-[#FAFAF8] p-3 dark:border-[#262932] dark:bg-[#101216]">
            <div className="fs-label">Tips total</div>
            <div className="mt-1 font-mono text-[18px] font-bold text-[#4E2A9E] dark:text-[#C4B5FD]">
              {profile.stats.total_attributed_tips_fort.toLocaleString()} FORT
            </div>
          </div>
        </div>
      </div>

      <section className="space-y-3">
        <h2 className="text-[15px] font-semibold">
          Attributed findings ({profile.disclosures.length})
        </h2>
        {profile.disclosures.length === 0 ? (
          <div className="fs-card p-5 text-[13px] text-[#71717A]">
            No attributed findings yet.
          </div>
        ) : (
          profile.disclosures.map((d) => (
            <div key={d.report_id} className="fs-card space-y-2 p-4">
              <div className="flex flex-wrap items-center gap-2">
                <span className="fs-pill-amber uppercase">{d.severity}</span>
                <span className="fs-pill-shielded">{d.reward_fort.toLocaleString()} FORT</span>
                <span className="font-mono text-[11.5px] text-[#71717A]">{d.report_id}</span>
              </div>
              <div className="text-[15px] font-semibold">{d.title}</div>
              {d.summary && (
                <p className="text-[12.5px] text-[#52525B] dark:text-[#A1A1AA]">{d.summary}</p>
              )}
            </div>
          ))
        )}
      </section>

      {profile.tips.length > 0 && (
        <section className="space-y-3">
          <h2 className="flex items-center gap-1.5 text-[15px] font-semibold">
            <Award className="h-4 w-4 text-[#4E2A9E]" /> Contributor tips ({profile.tips.length})
          </h2>
          {profile.tips.map((t) => (
            <div key={t.tip_id} className="fs-card space-y-1.5 p-4">
              <div className="flex flex-wrap items-center gap-2">
                <span className="fs-pill-shielded">{t.amount_fort.toLocaleString()} FORT</span>
                <span className="fs-pill-purple">{t.bucket}</span>
              </div>
              <p className="text-[13px]">{t.reason}</p>
              <a
                href={t.rationale_url}
                target="_blank"
                rel="noopener noreferrer"
                className="fs-link inline-flex items-center gap-1 font-mono text-[11.5px]"
              >
                Rationale <ExternalLink className="h-3 w-3" />
              </a>
            </div>
          ))}
        </section>
      )}
    </div>
  );
};
