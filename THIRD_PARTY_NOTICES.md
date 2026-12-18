# Third-party notices

## VK Teams TURN credential provider

The VK Teams guest TURN credential provider in `tunnel/tools/libwg-go/vk_teams.go` is adapted from the VK Teams implementation in [makriq-org/qwdtt](https://github.com/makriq-org/qwdtt), specifically `go_client/creds_teams.go`.

That upstream project is distributed under GNU General Public License version 3. The applicable license text is included at [LICENSES/GPL-3.0.txt](LICENSES/GPL-3.0.txt). The adapted source file carries an SPDX `GPL-3.0-only` identifier. Original copyright remains with its respective holders.

The provider was adapted to WG Turn's protected networking, process-local credential cache, stream lifecycle, and Android integration. It does not import qWDTT's on-disk credential store.
