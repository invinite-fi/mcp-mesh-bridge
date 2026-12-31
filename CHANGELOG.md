# Changelog

Notable changes to mcp-mesh-bridge. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and mcp-mesh-bridge uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.7] - 2026-12-31

### Changed

- **Client name:** the bridge registers as its display name and `(Claude Desktop)`, such as
  `Example Knowledge (Claude Desktop)`, so a server's sign-in page can say what is asking. It
  takes effect at the next browser sign-in.

### Fixed

- One expired sign-in opened several browser tabs, as each copy of the bridge Claude Desktop runs
  opened its own. One copy now opens the browser and the others wait for it.
- A sign-in failed with "port cannot be used" while another copy of the bridge was signing in.

## [0.1.6] - 2026-12-01

### Added

- **Branded releases from a workflow:** a private repository calls `branded.yml` with its
  display name, server URL and icon, and each bridge release is built as a release of its own
  ([README](https://github.com/invinite-fi/mcp-mesh-bridge#a-branded-build)).

### Fixed

- Requests in protocol 2026-07-28, which Claude Desktop sends to probe an extension, went out
  without `MCP-Protocol-Version`; a server that requires it refused them, and Claude fell back
  to 2025-11-25. They now carry `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name`.

## [0.1.5] - 2026-11-30

### Added

- The bridge logs the client, protocol version and capabilities Claude declares as it
  connects, in Claude Desktop's log for the extension.

## [0.1.4] - 2026-11-21

### Added

- **Local file upload:** for a server that offers `start_upload`, the bridge adds an
  `upload_local_file` tool that streams a file from this machine, given by path or picked in
  the system's file dialog, to the server's upload URL
  ([README](https://github.com/invinite-fi/mcp-mesh-bridge#uploading-local-files)).

## [0.1.3] - 2026-11-09

### Fixed

- `--version` printed 0.1.0 whatever the release; it now prints the manifest's version.

## [0.1.2] - 2026-10-29

### Changed

- **Breaking:** a branded build takes one icon, `--icon`; `--icon-dark` is gone.

### Fixed

- The Claude organisation allowlist refused a branded build with themed icons; builds now use
  manifest version 0.2, which it accepts.

## [0.1.1] - 2026-10-29

### Added

- `yarn bundle:branded --icon` gives a branded build an icon, and `--icon-dark` a variant for
  a dark theme.

## [0.1.0] - 2026-10-29

### Added

- **First release:** a Claude Desktop extension that relays Claude to an MCP server on a
  private network, signing in with OAuth. `--logout` signs out; `yarn bundle:branded` builds
  an organisation's own extension with the server URL built in.

[Unreleased]: https://github.com/invinite-fi/mcp-mesh-bridge/compare/v0.1.7...HEAD
[0.1.7]: https://github.com/invinite-fi/mcp-mesh-bridge/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/invinite-fi/mcp-mesh-bridge/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/invinite-fi/mcp-mesh-bridge/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/invinite-fi/mcp-mesh-bridge/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/invinite-fi/mcp-mesh-bridge/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/invinite-fi/mcp-mesh-bridge/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/invinite-fi/mcp-mesh-bridge/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/invinite-fi/mcp-mesh-bridge/releases/tag/v0.1.0
