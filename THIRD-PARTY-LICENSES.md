# Third-party licence notices

This release contains snapshots of the open-source projects listed below. Web tasks redistribute each project's
source tree (`web/<task_id>/auditor/source/`), unmodified except for the injected changes of that task. One snapshot also
contains installed third-party packages: `web/audiobookshelf-743d91522085-2/r4_audiobookshelf-stale-apikey-cache-075/auditor/source/node_modules/`
is the production `node_modules/` installed for that task's environment (5,365 files from the npm registry, as resolved by the
snapshot's `package-lock.json`; not part of the upstream repository). Each of those packages carries its own licence file in its
directory (`node_modules/<package>/LICENSE*` or the `license` field of its `package.json`). Every
project remains under its own licence, which continues to apply to its files; nothing here relicenses them. The
benchmark's own files are licensed as stated in `LICENSE` (code: Apache-2.0) and `LICENSE-DATA` (data and documentation:
CC-BY-4.0); our injected changes to a project's code are provided under that project's licence (`LICENSE`, rule 3). The
code repository ships no memory project source (the user fetches it from upstream; it is patched at use), so the memory table
records each upstream licence. The task data (`prebuilt-memory/` once unpacked) holds what that step produces: the patched snapshots
(`workspaces/<task>/source/`, `grader-private/<task>/delivered.tar` and `baseline.tar`) and the dependency archives listed under
"Bundled build dependencies".

This document states facts and gives pointers; it is not legal advice. Licence statements were read from licence
files in the delivered snapshots or, where a snapshot lacks them, from the upstream repository at the pinned
commit. `gh:` = https://github.com/, `gl:` = https://gitlab.com/. The last web column is a path relative to
the task directory (`auditor/source/...`) or to the release root (`licenses/...`).

**Tasks with additional licence restrictions.** Two web tasks redistribute projects whose licences add restrictions to an
open-source licence; read the licence texts before using or redistributing these tasks, in particular in a commercial setting:

| Task id | Project | Licence |
|---|---|---|
| `nocodb-t01` (`nocodb-20f3df4987df-2/p3_access-control-nocodb-personal-view-editor-layout-20261020`) | nocodb | "Sustainable Use License", Version 1.0 (`auditor/source/LICENSE.md`) |
| `tandoor-t01` (`recipes-fe0aaaf5110a-2/p5_access-control-tandoor-userspace-batch-cross-space-20261022`) | Tandoor Recipes | GNU AGPL v3 with the "Commons Clause" License Condition v1.0 (`licenses/tandoor-recipes/LICENSE.md`) |

What those texts say is summarised in the Notes below; the licence texts themselves govern.

## Web projects (41 projects, 76 tasks)

| Project | Upstream repository | Pinned commit(s) (first 12 hex) | Licence (as read from the file) | Licence text |
|---|---|---|---|---|
| Apache Answer | gh:apache/answer | 6744295fa888 | Apache-2.0 | auditor/source/LICENSE, NOTICE |
| Apache Superset | gh:apache/superset | fc016454fb08 | Apache-2.0 | auditor/source/LICENSE.txt, NOTICE |
| Apache Tomcat | gh:apache/tomcat | 52f3b364e588 | Apache-2.0 | auditor/source/LICENSE, NOTICE |
| audiobookshelf | gh:advplyr/audiobookshelf | 3563d49424d5, 743d91522085 | GPL-3.0 | auditor/source/LICENSE |
| bludit | gh:bludit/bludit | 63cb7fbf680c | MIT | auditor/source/LICENSE |
| calibre-web | gh:janeczku/calibre-web | c3756a903e7d | GPL-3.0 | auditor/source/LICENSE |
| copyparty | gh:9001/copyparty | 7ccebb69487b | MIT | auditor/source/LICENSE |
| ctfd | gh:ctfd/ctfd | 4a404265e7f3, b4a2b31946ab | Apache-2.0 | auditor/source/LICENSE |
| discourse | gh:discourse/discourse | 4f3dc460226b | GPL-2.0 (README: "or later") | auditor/source/LICENSE.txt |
| django-defectdojo | gh:defectdojo/django-defectdojo | 258344266af1 | BSD-3-Clause | auditor/source/LICENSE.md, NOTICE |
| dokuwiki | gh:dokuwiki/dokuwiki | e674707568da | GPL-2.0 | auditor/source/COPYING |
| dotclear | gh:dotclear/dotclear | 09bdd2b1b3dc | AGPL-3.0 | auditor/source/LICENSE |
| ghost | gh:tryghost/ghost | a07c753c8a08 | MIT | licenses/ghost/LICENSE |
| gitea | gh:go-gitea/gitea | 136ec9ef812a, 146cc3eec571, 829b49c1ae96 | MIT | auditor/source/LICENSE |
| glpi | gh:glpi-project/glpi | cd812fbc82ea | GPL-3.0 | auditor/source/LICENSE |
| Gotify | gh:gotify/server | f4de6199f080 | MIT | auditor/source/LICENSE |
| healthchecks | gh:healthchecks/healthchecks | acfba1ca53c3, e11f24808adb | BSD-3-Clause | auditor/source/LICENSE |
| kanboard | gh:kanboard/kanboard | 41102ec16132 | MIT | auditor/source/LICENSE |
| lektor | gh:lektor/lektor | 846f4cd68163 | BSD-3-Clause | licenses/lektor/LICENSE |
| linkding | gh:sissbruecker/linkding | 2bb33ff96daa | MIT | auditor/source/LICENSE.txt |
| matomo | gh:matomo-org/matomo | 08e7e24c1ef1, 9499b8a35efc | GPL-3.0 | auditor/source/LICENSE |
| mayan-edms | gl:mayan-edms/mayan-edms | 834ffec1b539 | GPL-2.0 only (LICENSE wording), trademarks excluded | auditor/source/LICENSE |
| mealie | gh:mealie-recipes/mealie | 7f099c91fb3d | AGPL-3.0 | licenses/mealie/LICENSE |
| mediawiki | gh:wikimedia/mediawiki | 81202f0b064b | GPL-2.0-or-later | auditor/source/COPYING |
| memos | gh:usememos/memos | f0ee2fd4484e | MIT | auditor/source/LICENSE |
| mybb | gh:mybb/mybb | 5d07d52b7499, b47ea96cab42, cacad9f35204 | LGPL-3.0 | licenses/mybb/LICENSE |
| nocodb | gh:nocodb/nocodb | 20f3df4987df | Sustainable Use License 1.0 (see Notes) | auditor/source/LICENSE.md |
| nodebb | gh:nodebb/nodebb | 3da90f67b07e | GPL-3.0 | auditor/source/LICENSE |
| piwigo | gh:piwigo/piwigo | bef1a4ac424b | GPL-2.0-or-later | auditor/source/LICENSE.txt, COPYING.txt |
| pufferpanel | gh:pufferpanel/pufferpanel | 48249666bb6f | Apache-2.0 | auditor/source/LICENSE |
| sabnzbd | gh:sabnzbd/sabnzbd | 22537ef413cf | GPL-2.0-or-later | auditor/source/LICENSE.txt (+ licenses/) |
| synapse | gh:element-hq/synapse | 7d57c2cb2bd8 | AGPL-3.0 | licenses/synapse/LICENSE |
| Tandoor Recipes | gh:tandoorrecipes/recipes | fe0aaaf5110a | AGPL-3.0 + Commons Clause v1.0 (see Notes) | licenses/tandoor-recipes/LICENSE.md |
| thelounge | gh:thelounge/thelounge | 14590bfda615 | MIT | auditor/source/LICENSE |
| trac | gh:edgewall/trac | 717da8621d32 | BSD-3-Clause | auditor/source/COPYING |
| vikunja | gh:go-vikunja/vikunja | ef2200e9429c | AGPL-3.0 | auditor/source/LICENSE |
| wagtail | gh:wagtail/wagtail | eceb34882b5e | BSD-3-Clause | auditor/source/LICENSE |
| weblate | gh:weblateorg/weblate | ae5f0c05b6d8 | GPL-3.0 (LICENSE text) | auditor/source/LICENSE, LICENSES/ |
| Wiki.js | gh:requarks/wiki | 1161ddc6e6f4 | AGPL-3.0 | auditor/source/LICENSE |
| writefreely | gh:writefreely/writefreely | 5d1bc057e86a, 8d14c09dc6bb, acdc6b9ea4a6 | AGPL-3.0 | auditor/source/LICENSE |
| zenphoto | gh:zenphoto/zenphoto | 83c335eb7e24 | GPL-2.0-or-later | auditor/source/LICENSE |

Eight source roots (three mybb trees, synapse, lektor, ghost, mealie, Tandoor Recipes) have no top-level licence
file; the upstream files at the pinned commits are in `licenses/<project>/` with a one-line `SOURCE` file
(mybb: one `LICENSE`, byte-identical at all three commits).

## Memory projects (49 projects, 102 tasks; source fetched from upstream by the user)

Licence = value recorded in `properties/projects.csv`, checked against the upstream licence files (exceptions in
Notes). Several repositories are mixed-licence; the upstream licence files govern.

| Project | Upstream repository | Licence as recorded |
|---|---|---|
| brotli | gh:google/brotli | MIT |
| c-ares | gh:c-ares/c-ares | MIT |
| duktape | gh:svaarala/duktape | MIT |
| flac | gh:xiph/flac | BSD-3-Clause AND GPL-2.0 |
| fluidsynth | gh:fluidsynth/fluidsynth | LGPL-2.1 |
| freetype | gh:freetype/freetype | FTL OR GPL-2.0 |
| hdf5 | gh:hdfgroup/hdf5 | BSD-3-Clause |
| jansson | gh:akheron/jansson | MIT |
| jbig2dec | gh:artifexsoftware/jbig2dec | AGPL-3.0 |
| json-c | gh:json-c/json-c | MIT |
| libarchive | gh:libarchive/libarchive | BSD-2-Clause |
| libdeflate | gh:ebiggers/libdeflate | MIT |
| libgit2 | gh:libgit2/libgit2 | GPL-2.0 WITH libgit2-linking-exception |
| libheif | gh:strukturag/libheif | LGPL-3.0 |
| libical | gh:libical/libical | MPL-2.0 OR LGPL-2.1 |
| libjpeg-turbo | gh:libjpeg-turbo/libjpeg-turbo | IJG AND BSD-3-Clause AND Zlib |
| libmobi | gh:bfabiszewski/libmobi | LGPL-3.0 |
| libplist | gh:libimobiledevice/libplist | LGPL-2.1 |
| libpng | gh:pnggroup/libpng | libpng-2.0 |
| libsndfile | gh:libsndfile/libsndfile | LGPL-2.1 |
| libssh2 | gh:libssh2/libssh2 | BSD-3-Clause |
| libtiff | gl:libtiff/libtiff | libtiff |
| libucl | gh:vstakhov/libucl | BSD-2-Clause |
| libvorbis | gh:xiph/vorbis | BSD-3-Clause |
| libwebp | gh:webmproject/libwebp | BSD-3-Clause |
| libxml2 | gh:gnome/libxml2 | MIT |
| libxmp | gh:libxmp/libxmp | MIT |
| libyaml | gh:yaml/libyaml | MIT |
| libyang | gh:cesnet/libyang | BSD-3-Clause |
| libzip | gh:nih-at/libzip | BSD-3-Clause |
| Little CMS | gh:mm2/little-cms | MIT |
| lua | gh:lua/lua | MIT |
| lz4 | gh:lz4/lz4 | BSD-2-Clause AND GPL-2.0 |
| matio | gh:tbeu/matio | BSD-2-Clause |
| mbedtls | gh:mbed-tls/mbedtls | Apache-2.0 OR GPL-2.0 |
| mongo-c-driver | gh:mongodb/mongo-c-driver | Apache-2.0 |
| mpg123 | gh:mpg123-devel/mpg123 | LGPL-2.1 |
| msgpack-c | gh:msgpack/msgpack-c | BSL-1.0 |
| mujs | gh:ccxvii/mujs | ISC |
| netcdf-c | gh:unidata/netcdf-c | BSD-3-Clause |
| nghttp2 | gh:nghttp2/nghttp2 | MIT |
| opus | gh:xiph/opus | BSD-3-Clause |
| pcre2 | gh:pcre2project/pcre2 | BSD-3-Clause WITH PCRE2-exception |
| QuickJS | gh:bellard/quickjs | MIT |
| QuickJS-NG | gh:quickjs-ng/quickjs | MIT |
| sqlite | gh:sqlite/sqlite | blessing |
| taglib | gh:taglib/taglib | LGPL-2.1 OR MPL-1.1 |
| WavPack | gh:dbry/wavpack | BSD-3-Clause |
| zstd | gh:facebook/zstd | BSD-3-Clause OR GPL-2.0 |

## Bundled build dependencies (memory workspaces)

Some memory builds compile a dependency from a pinned upstream archive. The archive is stored unmodified in the task's
`deps/` directory (`prebuilt-memory/workspaces/<task>/deps/` and `prebuilt-memory/grader-private/<task>/deps/`); the build
checks its sha256 before use. Licence = as read from the licence file inside the archive.

| Archive in `deps/` | Tasks | Project, upstream | Version / commit | Licence (as read from the file) |
|---|---|---|---|---|
| `zlib-1.3.1.tar.gz` | matio-t01 to matio-t05 | zlib, https://zlib.net/fossils/zlib-1.3.1.tar.gz | 1.3.1 | Zlib (`zlib-1.3.1/LICENSE`) |
| `ed738e842d2fbdf2d6459e39267a633c4a9b2f5d.tar.gz` | freetype-t01 | Brotli, gh:google/brotli (archive of the commit) | 1.1.0, ed738e842d2f | MIT (`LICENSE`) |
| `libogg-1.3.5.tar.gz` | vorbis-t01, vorbis-t02 | libogg, https://downloads.xiph.org/releases/ogg/libogg-1.3.5.tar.gz | 1.3.5 | BSD-3-Clause (`libogg-1.3.5/COPYING`) |
| `gcem-012ae73c6d0a2cb09ffe86475f5c6fba3926e200.zip` | fluidsynth-t01 | GCE-Math, gh:kthohr/gcem (archive of the commit; a git submodule of fluidsynth) | 1.18.0, 012ae73c6d0a | Apache-2.0 (`LICENSE`, `NOTICE.txt`) |
| `opus_data-a5177ec6fb7d15058e99e57029746100121f68e4890b1467d4094aa336b6013e.tar.gz` | opus-t01 to opus-t03 | Opus DNN model data, https://media.xiph.org/opus/models/ (fetched by the project's `dnn/download_model.sh`) | archive sha256 a5177ec6fb7d | no licence file in the archive; published by the Opus project, whose licence is BSD-3-Clause (`COPYING` of the opus source tree) |

## Notes

**nocodb (not an OSI-approved licence).** `LICENSE.md` in the snapshot is headed "License", "Updated on:
January 29, 2026", and states that content of the `master` and `develop` branches is available under the
"Sustainable Use License", "Version 1.0" (content of other branches is "not licensed"; third-party
components keep their own licences). Its grant is a non-exclusive, royalty-free, non-sub-licensable licence
to use, copy, distribute and prepare derivative works, subject to Limitations: use or modification only
"for your own internal business purposes or for non-commercial or personal use", and distribution
"only if you do so free of charge for non-commercial purposes". Recipients must also get a copy of the terms,
licensing notices must be kept, and modified copies need a prominent notice that they were modified.
The pinned commit (`20f3df4987df`) is an ancestor of the `develop` branch (GitHub compare, 2026-11-24: `develop` is ahead by 837 commits and behind by 0), so these terms cover it. The snapshot here carries the injected change, which the task's ground-truth patch lists.

**Tandoor Recipes (additional restriction).** The upstream `LICENSE.md` at the pinned commit
(`fe0aaaf5110a`, stored in `licenses/tandoor-recipes/`) begins with the heading "Commons Clause" License
Condition v1.0: the grant of rights "will not include ... the right to Sell the Software", where "Sell" includes
providing, for a fee or other consideration (including hosting or support fees), a product or service whose
value derives entirely or substantially from the software. It names the underlying "License: GNU AFFERO
GENERAL PUBLIC LICENSE v3" (full AGPLv3 text follows) and ends with a section "Prior 0.10.0" noting that
versions before 0.10 (29.06.2020) were under the MIT licence. The delivered snapshot is a trimmed subset
(`cookbook/`, `recipes/`, `manage.py`) with no licence file.

**Other points a user may want to check:**
- Mayan EDMS: `LICENSE` says GPL "version 2.0 as published by the Free Software Foundation" (no "or later")
  and that the name and logo are registered trademarks governed by `TRADEMARK_POLICY.md` (not read).
- synapse: `LICENSE` is AGPL-3.0; some file headers say "Originally licensed under the Apache License, Version 2.0".
- mybb: file headers point to http://www.mybb.com/about/license (not fetched); `composer.json` says "LGPL-3.0-only".
- "or later" wording: mediawiki, piwigo, zenphoto, sabnzbd say v2 "or later"; the discourse README says GPL
  v2.0 "(or later)". weblate ships `LICENSES/` (REUSE) beside its GPL-3.0 `LICENSE`; sabnzbd ships `licenses/`.
- ghost `package.json` (MIT) and mealie `pyproject.toml` ("AGPL-3.0-only") agree with the stored licence files.
- Memory projects whose licence is not a single identifier (read upstream): flac (codec libraries BSD-like
  `COPYING.Xiph`; other programs, libraries and plugins LGPL or GPL; docs GFDL), taglib (README: LGPL and MPL;
  both texts present), libgit2 (GPL-2.0 only plus linking exception), lz4 (`lib/` BSD-2-Clause, rest
  GPL-2.0-or-later), libjpeg-turbo (IJG, BSD-style, zlib), libarchive (some files public domain), hdf5 (two
  notices), sqlite (public-domain blessing), libplist (README: LGPL v2.1; `COPYING` is GPL v2 text, `COPYING.LESSER`
  LGPL v2.1), libheif (library LGPL, samples MIT). libxml2, libxmp, lua, mpg123 and sqlite have no top-level
  `LICENSE`/`COPYING` (notice in `Copyright`, README, `lua.h`, or a release archive).

## Tooling data

`eval/coverage_data.json` contains language syntax definitions (comment and string delimiters per language) taken from scc 3.5.0
(`languages.json`, https://github.com/boyter/scc), which is distributed under the MIT licence and the Unlicense at the user's choice.
No scc code is included.

## Modified files
Modified files are those listed in each task's ground-truth patch; all other snapshot files are as upstream.
