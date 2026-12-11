import { useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

type Props = {
  text: string;
  /** Optional short label for screen readers; defaults to text */
  label?: string;
  /** Prefer "below" near the top of the viewport (e.g. sticky topbar). */
  placement?: "above" | "below";
};

type BubblePos = {
  left: number;
  top: number;
  placement: "above" | "below";
  arrowLeft: number;
};

/** Inline info icon with hover/focus tooltip (fixed portal — escapes modal overflow). */
export default function HelpTip({ text, label, placement = "above" }: Props) {
  const triggerRef = useRef<HTMLSpanElement>(null);
  const bubbleRef = useRef<HTMLSpanElement>(null);
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<BubblePos | null>(null);

  useLayoutEffect(() => {
    if (!open || !triggerRef.current || !bubbleRef.current) return;

    const place = () => {
      const trigger = triggerRef.current;
      const bubble = bubbleRef.current;
      if (!trigger || !bubble) return;

      const r = trigger.getBoundingClientRect();
      const margin = 8;
      const bw = bubble.offsetWidth;
      const bh = bubble.offsetHeight;

      let next: "above" | "below" = placement;
      let top =
        next === "below" ? r.bottom + margin : r.top - bh - margin;
      if (next === "above" && top < margin) {
        next = "below";
        top = r.bottom + margin;
      } else if (next === "below" && top + bh > window.innerHeight - margin) {
        next = "above";
        top = Math.max(margin, r.top - bh - margin);
      }

      let left = r.left + r.width / 2 - bw / 2;
      left = Math.max(margin, Math.min(left, window.innerWidth - bw - margin));
      const arrowLeft = Math.min(
        Math.max(12, r.left + r.width / 2 - left),
        bw - 12,
      );

      setPos({ left, top, placement: next, arrowLeft });
    };

    place();
    window.addEventListener("scroll", place, true);
    window.addEventListener("resize", place);
    return () => {
      window.removeEventListener("scroll", place, true);
      window.removeEventListener("resize", place);
    };
  }, [open, placement, text]);

  if (!text?.trim()) return null;

  return (
    <span
      ref={triggerRef}
      className="help-tip"
      tabIndex={0}
      aria-label={label || text}
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
      onFocus={() => setOpen(true)}
      onBlur={() => setOpen(false)}
    >
      <svg
        className="help-tip-icon"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <circle cx="12" cy="12" r="10" />
        <path d="M12 16v-4" />
        <path d="M12 8h.01" />
      </svg>
      {open &&
        createPortal(
          <span
            ref={bubbleRef}
            className={`help-tip-bubble help-tip-bubble--portal${
              pos?.placement === "below" ? " help-tip-bubble--below" : ""
            }`}
            role="tooltip"
            style={
              pos
                ? {
                    left: pos.left,
                    top: pos.top,
                    ["--help-arrow-left" as string]: `${pos.arrowLeft}px`,
                    opacity: 1,
                    visibility: "visible",
                  }
                : { opacity: 0, visibility: "hidden", left: -9999, top: 0 }
            }
          >
            {text}
          </span>,
          document.body,
        )}
    </span>
  );
}
