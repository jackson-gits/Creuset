import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium transition-colors",
  {
    variants: {
      variant: {
        default: "border-transparent bg-primary text-primary-foreground",
        secondary: "border-border bg-secondary text-secondary-foreground",
        outline: "border-border text-foreground",
        pass: "border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300",
        fail: "border-red-500/30 bg-red-500/12 text-red-700 dark:text-red-300",
        warn: "border-amber-500/35 bg-amber-500/12 text-amber-800 dark:text-amber-300",
        info: "border-sky-500/30 bg-sky-500/12 text-sky-700 dark:text-sky-300",
      },
    },
    defaultVariants: {
      variant: "secondary",
    },
  }
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
