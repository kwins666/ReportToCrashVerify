"""Host platform adapters for Report-to-Crash-Verify installation."""

from __future__ import annotations

from . import dsh
from .dsh import PlatformError

SUPPORTED_PLATFORMS = ('dsh',)


def resolve(platform: str, home, platform_dir=None, env=None, *, home_explicit=False):
    """Resolve a supported platform or fail closed with an actionable error."""
    if platform == 'dsh':
        return dsh.resolve(
            home, platform_dir=platform_dir, env=env, home_explicit=home_explicit)
    supported = ', '.join(SUPPORTED_PLATFORMS)
    raise PlatformError(
        'UNSUPPORTED_PLATFORM',
        f'unsupported platform {platform!r}; supported platforms: {supported}. '
        'Claude Code and Codex are not claimed compatible by this release.',
    )
