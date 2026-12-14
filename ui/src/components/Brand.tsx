import { useId } from "react";
import type { Branding } from "../lib/branding";

/**
 * The oauthz mark (assets/icon.svg), inline so it needs no URL and works
 * under any operator route mapping.
 */
export function Mark({ size = 32, title }: { size?: number; title?: string }) {
  const bg = useId();
  return (
    <svg className="mark" width={size} height={size} viewBox="0 0 128 128" role={title ? "img" : undefined} aria-hidden={title ? undefined : true} aria-label={title}>
      <defs>
        <linearGradient id={bg} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#292524" />
          <stop offset="1" stopColor="#0C0A09" />
        </linearGradient>
      </defs>
      <rect width="128" height="128" rx="28" fill={`url(#${bg})`} />
      <circle cx="64" cy="79" r="24" fill="none" stroke="#fff" strokeWidth="11" />
      <path d="M29.5 23.8 L43 40 M98.5 23.8 L85 40" stroke="#F59E0B" strokeWidth="11" strokeLinecap="round" />
      <circle cx="64" cy="75" r="5.5" fill="#F59E0B" />
      <path d="M61 77 H67 L68.5 88 H59.5 Z" fill="#F59E0B" />
    </svg>
  );
}

/**
 * The tenant's or org's logo (with its dark-mode variant), or the oauthz
 * mark when none is configured.
 */
export function Logo({ b, size, alt = "" }: { b: Branding; size: number; alt?: string }) {
  return (
    <a href={b.logo_link_url ?? "/"} aria-label={alt || b.display_name || "oauthz home"} referrerPolicy="no-referrer">
      {b.logo_url ? (
        <picture>
          {b.logo_dark_url ? <source media="(prefers-color-scheme: dark)" srcSet={b.logo_dark_url} /> : null}
          <img src={b.logo_url} alt="" />
        </picture>
      ) : <Mark size={size} />}
    </a>
  );
}
