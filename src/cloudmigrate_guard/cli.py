"""Command-line entry points for local CloudTrail review."""

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .api import scan_path
from .contracts import SEVERITIES
from .reporting import render, selected_findings
from .rules import list_rules


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cloudmigrate-guard", description="Review saved AWS CloudTrail logs offline."
    )
    p.add_argument("--version", action="version", version=__version__)
    commands = p.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="Analyze a local file or directory")
    scan.add_argument("path", type=Path)
    scan.add_argument("--baseline", type=Path, help="Earlier logs for optional behavioral analysis")
    scan.add_argument("--config", type=Path)
    scan.add_argument("--no-anomaly", action="store_true")
    scan.add_argument("--format", choices=("text", "json", "csv", "markdown", "html"), default="text")
    scan.add_argument(
        "--out", type=Path, help="Create a new report file; existing files are protected"
    )
    scan.add_argument(
        "--min-severity", choices=SEVERITIES, default="info", help="Display filter only"
    )
    scan.add_argument(
        "--fail-on", choices=SEVERITIES, help="Exit 1 when any finding meets this threshold"
    )
    rules = commands.add_parser("rules", help="List the bundled detection catalogue")
    rules.add_argument("--format", choices=("text", "json"), default="text")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "rules":
            rules = list_rules()
            if args.format == "json":
                print(json.dumps(rules, indent=2))
            else:
                for rule in rules:
                    print(
                        f"{rule.get('id', rule.get('rule_id', ''))}  {rule['severity']:8}  {rule['title']}"
                    )
            return 0
        if args.out is not None:
            target = args.out.resolve()
            roots = [args.path] + ([args.baseline] if args.baseline else [])
            for source in roots:
                source = source.resolve()
                if target == source or (source.is_dir() and target.is_relative_to(source)):
                    raise ValueError("Keep report output outside the input and baseline paths.")
            if args.config and target == args.config.resolve():
                raise ValueError("The output cannot replace the configuration file.")
        report = scan_path(
            args.path,
            baseline=args.baseline,
            config_path=args.config,
            enable_anomaly=not args.no_anomaly,
        )
        content = render(report, args.format, args.min_severity)
        if args.out is None:
            sys.stdout.write(content)
        else:
            with args.out.open("x", encoding="utf-8", newline="") as destination:
                destination.write(content)
            print(f"Report written to {args.out}", file=sys.stderr)
        if not report["complete"]:
            print(
                "Input was incomplete. Review the input issues before using this report.",
                file=sys.stderr,
            )
            return 2
        if args.fail_on is not None and selected_findings(report, args.fail_on):
            return 1
        return 0
    except (ValueError, OSError, RuntimeError) as exc:
        print("cloudmigrate-guard: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
