# Copyright (C) 2026 Postquant Labs Incorporated
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Ending an interrupted command the way an interrupted process ends."""

from __future__ import annotations

import os
import signal
import threading

import click

# 0xC000013A in its signed 32-bit form: Windows reads the exit status as the same bits, and Python 3.13.0
# fails with OverflowError on a SystemExit code that does not fit a 32-bit C `long` (gh-125842, fixed in 3.13.1).
_STATUS_CONTROL_C_EXIT = 0xC000013A - 2**32


class InterruptibleGroup(click.Group):
    """A group whose commands end as an interrupted process does, wherever in them Ctrl-C lands."""

    def invoke(self, ctx: click.Context) -> object:
        try:
            return super().invoke(ctx)
        except KeyboardInterrupt:
            _exit_interrupted()
            raise


def _exit_interrupted() -> None:
    """End the process as an uncaught Ctrl-C ends a Python script.

    Click would report the interrupt as "Aborted!" and exit status 1, which
    the commands' exit codes reserve for one that failed. On POSIX the
    process dies of SIGINT, since a calling shell loop or make only stops
    when its child died of the signal. Windows has no such death, and
    Python exits there with STATUS_CONTROL_C_EXIT instead. Returns off the
    main thread, where neither can be done, and on any other platform; the
    caller then re-raises the interrupt.
    """
    if threading.current_thread() is not threading.main_thread():
        return
    if os.name == "nt":
        raise SystemExit(_STATUS_CONTROL_C_EXIT)
    if os.name == "posix":
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        os.kill(os.getpid(), signal.SIGINT)
