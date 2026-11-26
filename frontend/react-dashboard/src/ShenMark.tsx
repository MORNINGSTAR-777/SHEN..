import React from "react";

interface ShenMarkProps {
  className?: string;
}

export default function ShenMark({ className = "" }: ShenMarkProps) {
  return (
    <svg className={`shen-mark ${className}`} viewBox="0 0 64 64" aria-hidden="true">
      <circle className="shen-mark-orbit" cx="32" cy="32" r="27" />
      <path className="shen-mark-links" d="M32 13v10m0 18v10M13 32h10m18 0h10M18.6 18.6l7.1 7.1m12.6 12.6 7.1 7.1m0-26.8-7.1 7.1m-12.6 12.6-7.1 7.1" />
      <circle className="shen-mark-node" cx="32" cy="10" r="3" />
      <circle className="shen-mark-node" cx="54" cy="32" r="3" />
      <circle className="shen-mark-node" cx="32" cy="54" r="3" />
      <circle className="shen-mark-node" cx="10" cy="32" r="3" />
      <path className="shen-mark-core" d="m32 22 10 5.5v11L32 44l-10-5.5v-11z" />
      <circle className="shen-mark-center" cx="32" cy="33" r="3" />
    </svg>
  );
}
