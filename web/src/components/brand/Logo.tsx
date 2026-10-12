import { useId } from "react";

/**
 * The SecureScan mark: a shield whose inner S-curve is a data-flow path running from a hollow *source* node to a solid
 * *sink* node - the thing the product traces. Gradient is the brand's teal -> sky; the glyph is deep ink.
 */
export function LogoMark({ size = 32, title }: { size?: number; title?: string }) {
  const id = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" role={title ? "img" : undefined} aria-label={title} aria-hidden={title ? undefined : true} focusable="false">
      <defs>
        <linearGradient id={`${id}-g`} x1="10" y1="4" x2="54" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#5eead4" />
          <stop offset="0.55" stopColor="#2dd4bf" />
          <stop offset="1" stopColor="#38bdf8" />
        </linearGradient>
        <linearGradient id={`${id}-s`} x1="32" y1="4" x2="32" y2="32" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#fff" stopOpacity="0.55" />
          <stop offset="1" stopColor="#fff" stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d="M32 3.5 55.5 11.5V31C55.5 45.5 45.5 55.5 32 61 18.5 55.5 8.5 45.5 8.5 31V11.5Z" fill={`url(#${id}-g)`} />
      <path d="M32 3.5 55.5 11.5V31C55.5 45.5 45.5 55.5 32 61 18.5 55.5 8.5 45.5 8.5 31V11.5Z" fill={`url(#${id}-s)`} />
      <path d="M23 21.5C40 18.5 46 29.5 32 32.2 18 35 24 46 41 42.5" fill="none" stroke="#04131c" strokeWidth="3.6" strokeLinecap="round" />
      <circle cx="23" cy="21.5" r="4.6" fill="#5eead4" stroke="#04131c" strokeWidth="3" />
      <circle cx="41" cy="42.5" r="5" fill="#04131c" />
    </svg>
  );
}

export function Logo({ size = 32, wordmark = true, className = "" }: { size?: number; wordmark?: boolean; className?: string }) {
  return (
    <span className={`logo ${className}`} style={{ ["--logo-size" as string]: `${size}px` }}>
      <LogoMark size={size} title={wordmark ? undefined : "SecureScan"} />
      {wordmark && (
        <span className="wordmark" aria-label="SecureScan">
          <span className="wordmark-a">Secure</span>
          <span className="wordmark-b">Scan</span>
        </span>
      )}
    </span>
  );
}
