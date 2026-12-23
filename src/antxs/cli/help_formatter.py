"""Custom terminal help formatter for ANTXS."""

from __future__ import annotations

import sys
import textwrap
from typing import Any

import click
from typer.core import TyperGroup

from antxs import __version__


class ANTXSHelpGroup(TyperGroup):
    """Nmap-style CLI help with ANTXS identity."""

    COMMAND_SECTIONS = (
        ("GENERAL", ("version", "doctor")),
        ("ASSESSMENT", ("scan", "scope")),
        ("TOOLS & INVENTORY", ("tools",)),
        (
            "RESULTS & REPORTING",
            ("dashboard", "report", "history", "finding"),
        ),
        ("CONFIGURATION & MAINTENANCE", ("config", "update")),
    )

    EXAMPLES = (
        "antxs version",
        "antxs doctor",
        "antxs tools",
        "antxs scan --help",
        "antxs report --help",
    )

    def format_help(
        self,
        ctx: Any,
        formatter: Any,
    ) -> None:
        width = getattr(formatter, "width", 80) or 80

        color_enabled = ctx.color if ctx.color is not None else sys.stdout.isatty()

        def paint(value: str, color: str) -> str:
            if color_enabled:
                return click.style(value, fg=color, bold=True)
            return value

        def write_entry(
            name: str,
            description: str,
            name_width: int,
        ) -> None:
            description_width = max(24, width - name_width - 6)

            lines = textwrap.wrap(
                description,
                width=description_width,
                break_long_words=False,
                break_on_hyphens=False,
            ) or [""]

            label = paint(name.ljust(name_width), "bright_blue")
            formatter.write(f"  {label}  {lines[0]}\n")

            indent = " " * (name_width + 4)

            for line in lines[1:]:
                formatter.write(f"{indent}{line}\n")

        # ANTXS identity
        logo = r"""
     _    _   _ _______  ______
    / \  | \ | |_   _\ \/ / ___|
   / _ \ | \| | | |  \  /\___ \
  / ___ \| |\  | | |  /  \ ___) |
 /_/   \_\_| \_| |_| /_/\_\____/
""".strip("\n")

        formatter.write(paint(logo, "bright_blue") + "\n")
        formatter.write(
            paint(
                f"ANTXS v{__version__}  |  LOCAL-FIRST CLI",
                "cyan",
            )
            + "\n\n"
        )

        # Usage
        formatter.write(
            paint("Usage:", "cyan") + f" {ctx.command_path} [OPTIONS] COMMAND [ARGS]...\n\n"
        )

        formatter.write(
            "Unified Cyber Security Assessment Platform (local-first & privacy-first).\n\n"
        )

        # Build command registry with explicit None filtering.
        commands: dict[str, Any] = {}

        for name in self.list_commands(ctx):
            command = self.get_command(ctx, name)

            if command is not None:
                commands[name] = command

        listed: set[str] = set()

        # Group commands by category.
        for section, names in self.COMMAND_SECTIONS:
            entries = [(name, commands[name]) for name in names if name in commands]

            if not entries:
                continue

            listed.update(name for name, _ in entries)

            formatter.write(paint(f"{section}:", "cyan") + "\n")

            name_width = max(len(name) for name, _ in entries)

            for name, command in entries:
                description = command.get_short_help_str(limit=240)
                write_entry(name, description, name_width)

            formatter.write("\n")

        # Keep any future commands visible.
        remaining = [(name, command) for name, command in commands.items() if name not in listed]

        if remaining:
            formatter.write(paint("OTHER COMMANDS:", "cyan") + "\n")

            name_width = max(len(name) for name, _ in remaining)

            for name, command in remaining:
                write_entry(
                    name,
                    command.get_short_help_str(limit=240),
                    name_width,
                )

            formatter.write("\n")

        # Help option.
        formatter.write(paint("OPTIONS:", "cyan") + "\n")

        help_option = self.get_help_option(ctx)

        if help_option is not None:
            record = help_option.get_help_record(ctx)

            if record:
                option, description = record
                label = paint(option, "bright_blue")
                formatter.write(f"  {label}  {description}\n")

        # Examples.
        formatter.write("\n")
        formatter.write(paint("EXAMPLES:", "cyan") + "\n")

        for example in self.EXAMPLES:
            formatter.write(f"  {example}\n")
