import type { ButtonHTMLAttributes, HTMLAttributes, ReactNode } from "react";
import { AlertTriangle, Inbox } from "lucide-react";
import { cn } from "@/utils/cn";
import type { AgentExecutionStatus, SeverityLevel } from "@/types/sentinelx";

export function Card({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("sx-panel rounded-xl", className)} {...props} />;
}

export function CardHeader({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn(
        "flex items-center justify-between gap-4 border-b border-line-subtle px-5 py-3.5",
        className
      )}
      {...props}
    />
  );
}

export function CardTitle({ className, ...props }: HTMLAttributes<HTMLHeadingElement>) {
  return (
    <h3
      className={cn("text-sm font-semibold tracking-tight text-ink", className)}
      {...props}
    />
  );
}

export function CardContent({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("p-5", className)} {...props} />;
}

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "sm" | "md";
}

export function Button({
  variant = "primary",
  size = "md",
  className,
  ...props
}: ButtonProps) {
  const variants: Record<NonNullable<ButtonProps["variant"]>, string> = {
    primary:
      "bg-accent text-[#05080F] font-semibold hover:bg-[#70e1f8] disabled:opacity-45",
    secondary:
      "border border-line bg-raised text-ink hover:border-accent/45 hover:text-ink disabled:opacity-50",
    ghost:
      "text-ink-muted hover:bg-raised hover:text-ink disabled:opacity-50",
    danger:
      "border border-[#FF5470]/40 bg-[#FF5470]/12 text-[#FF8DA1] hover:bg-[#FF5470]/22 disabled:opacity-50",
  };
  const sizes: Record<NonNullable<ButtonProps["size"]>, string> = {
    sm: "h-8 px-3 text-xs",
    md: "h-9 px-4 text-sm",
  };

  return (
    <button
      className={cn(
        "inline-flex items-center justify-center gap-2 rounded-lg transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent disabled:cursor-not-allowed",
        variants[variant],
        sizes[size],
        className
      )}
      {...props}
    />
  );
}

export function Badge({
  className,
  children,
}: {
  className?: string;
  children: ReactNode;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border border-line bg-raised px-2 py-0.5 text-xs font-medium text-ink-muted",
        className
      )}
    >
      {children}
    </span>
  );
}

const SEVERITY_STYLES: Record<SeverityLevel, string> = {
  critical: "border-[#FF5470]/40 bg-[#FF5470]/14 text-[#FF8DA1] shadow-[0_0_12px_rgba(255,84,112,0.2)]",
  high: "border-[#F58A42]/40 bg-[#F58A42]/14 text-[#F8B07C]",
  medium: "border-[#F5B14C]/40 bg-[#F5B14C]/14 text-[#F8CE88]",
  low: "border-[#2BD999]/35 bg-[#2BD999]/12 text-[#73E5BA]",
};

export function SeverityBadge({ severity }: { severity: SeverityLevel }) {
  const label = severity.charAt(0).toUpperCase() + severity.slice(1);
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium",
        SEVERITY_STYLES[severity]
      )}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {label}
    </span>
  );
}

const STATUS_STYLES: Record<string, string> = {
  completed: "border-[#2BD999]/35 bg-[#2BD999]/10 text-[#73E5BA]",
  ok: "border-[#2BD999]/40 bg-[#2BD999]/12 text-[#73E5BA] shadow-[0_0_10px_rgba(43,217,153,0.18)]",
  success: "border-[#2BD999]/35 bg-[#2BD999]/10 text-[#73E5BA]",
  running: "border-[#4FD8F5]/45 bg-[#4FD8F5]/12 text-[#9BE6F7]",
  pending: "border-[#F5B14C]/35 bg-[#F5B14C]/10 text-[#F8CE88]",
  skipped: "border-[#8796AD]/30 bg-[#8796AD]/10 text-[#A8B5C9]",
  no_report: "border-[#8796AD]/30 bg-[#8796AD]/10 text-[#A8B5C9]",
  completed_with_errors: "border-[#F5B14C]/40 bg-[#F5B14C]/12 text-[#F8CE88]",
  failed: "border-[#FF5470]/40 bg-[#FF5470]/12 text-[#FF8DA1]",
  provider_unavailable: "border-[#FF5470]/40 bg-[#FF5470]/12 text-[#FF8DA1]",
  unavailable: "border-[#FF5470]/40 bg-[#FF5470]/12 text-[#FF8DA1]",
  not_executed: "border-[#4FD8F5]/30 bg-[#4FD8F5]/10 text-[#9BE6F7]",
};

export function StatusPill({
  status,
  label,
}: {
  status: AgentExecutionStatus | string;
  label?: string;
}) {
  const display =
    label ??
    status
      .replace(/_/g, " ")
      .replace(/^\w/, (c) => c.toUpperCase());
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium",
        STATUS_STYLES[status] ?? "border-line bg-raised text-ink-muted"
      )}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {display}
    </span>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return (
    <div
      className={cn("animate-pulse rounded-xl bg-raised/70", className)}
      aria-hidden="true"
    />
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon?: ReactNode;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-line bg-panel/60 px-6 py-10 text-center">
      <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-lg border border-line bg-raised text-ink-muted">
        {icon ?? <Inbox className="h-5 w-5" />}
      </div>
      <h4 className="text-sm font-semibold text-ink">{title}</h4>
      <p className="mt-1 max-w-md text-xs leading-relaxed text-ink-muted">{description}</p>
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function ErrorBanner({
  title = "Error",
  message,
  onRetry,
}: {
  title?: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="flex items-start gap-3 rounded-xl border border-[#FF5470]/40 bg-[#FF5470]/12 p-4 text-sm text-[#FFC4CF]">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#FF5470]" />
      <div className="flex-1">
        <div className="font-semibold text-[#FFD5DD]">{title}</div>
        <p className="mt-0.5 text-xs leading-relaxed text-[#FFC4CF]/90">{message}</p>
      </div>
      {onRetry ? (
        <Button variant="danger" size="sm" onClick={onRetry}>
          Retry
        </Button>
      ) : null}
    </div>
  );
}
