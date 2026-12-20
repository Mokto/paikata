# Changelog

## [0.21.0](https://github.com/Mokto/paikata/compare/v0.20.0...v0.21.0) (2026-12-20)


### Features

* add `paikata scala-syntax` to check Scala 2 and 3 grammar natively ([#213](https://github.com/Mokto/paikata/issues/213)) ([41faf30](https://github.com/Mokto/paikata/commit/41faf30a6c6eddbda516056302e122776950360a))
* analyze all 33 C# SAST policies natively in Rust, with no Opengrep fallback ([#210](https://github.com/Mokto/paikata/issues/210)) ([3132f92](https://github.com/Mokto/paikata/commit/3132f9206a5512c8b61dd201d5b91c79f166a58b))
* check Debian, Ubuntu and Alpine image archives in Rust without Trivy ([#211](https://github.com/Mokto/paikata/issues/211)) ([c03e61e](https://github.com/Mokto/paikata/commit/c03e61e997bb2807acd93d6d85ff7670c63cb09d))
* extract installed Node.js packages from Docker and OCI archives in Rust ([#234](https://github.com/Mokto/paikata/issues/234)) ([5c5e76c](https://github.com/Mokto/paikata/commit/5c5e76cf357737ee4de6780e8d46bc1db503ed89))
* extract installed Python distributions from Docker and OCI archives in Rust ([#239](https://github.com/Mokto/paikata/issues/239)) ([7ef22ac](https://github.com/Mokto/paikata/commit/7ef22ac2ab7b3ce65b087883a0898b0ee922f354))
* **image:** accept compact saved SBOMs for native licence checks ([#221](https://github.com/Mokto/paikata/issues/221)) ([c520dd6](https://github.com/Mokto/paikata/commit/c520dd6a0a9d778484ef80a6122680acb200693f))
* **image:** classify installed Node.js licences in saved OS image SBOMs ([#225](https://github.com/Mokto/paikata/issues/225)) ([1892c04](https://github.com/Mokto/paikata/commit/1892c043559008d3bc59d21e77ad39ebc41b1e2e))
* **image:** classify saved Python and Go licences in Rust ([#230](https://github.com/Mokto/paikata/issues/230)) ([4b5a198](https://github.com/Mokto/paikata/commit/4b5a1984b67aeed9c3e8e1fb13fc5bde24ee4bf5))
* **image:** decode saved OS package inventories and index deployment metadata in Rust ([#212](https://github.com/Mokto/paikata/issues/212)) ([1e86393](https://github.com/Mokto/paikata/commit/1e863930464c366f1f7624b3fd317eb1e57163be))
* **image:** read single-image OCI archives and stream zstd layers ([#214](https://github.com/Mokto/paikata/issues/214)) ([7ac75dc](https://github.com/Mokto/paikata/commit/7ac75dc52c6e2d577380b8e62a40737accc02223))
* **image:** recheck saved OS package licences in Rust ([#216](https://github.com/Mokto/paikata/issues/216)) ([0baa671](https://github.com/Mokto/paikata/commit/0baa6713520c74a50ece10badc3f6e79f7f3b0d9))
* **provenance:** verify standard RSA statement signatures in Rust ([#222](https://github.com/Mokto/paikata/issues/222)) ([30853e2](https://github.com/Mokto/paikata/commit/30853e29817a118ba8fff2da96528b692ec941a2))


### Bug Fixes

* **iac:** parse HEALTHCHECK flags and classify ERB YAML natively ([#202](https://github.com/Mokto/paikata/issues/202)) ([7662d9b](https://github.com/Mokto/paikata/commit/7662d9bf45e4c755b28eca6a70e10b324b7ee865))


### Performance Improvements

* fetch lifecycle and enrichment JSON over HTTPS in Rust instead of curl ([#228](https://github.com/Mokto/paikata/issues/228)) ([e68a703](https://github.com/Mokto/paikata/commit/e68a703d7021486853dd81adf06a8e3d642d7687))
* **image:** read smaller upper layers first to avoid wasted decompression ([#215](https://github.com/Mokto/paikata/issues/215)) ([dbccad0](https://github.com/Mokto/paikata/commit/dbccad06733f6dd83fdcec30d040d495d05e68dd))
* map verified worker SBOM copy when parsing large inventories ([#232](https://github.com/Mokto/paikata/issues/232)) ([b4699d6](https://github.com/Mokto/paikata/commit/b4699d60f89228355c8a22aa228066eed8423801))
* release component descriptions while parsing mapped worker inventories ([#236](https://github.com/Mokto/paikata/issues/236)) ([19932e3](https://github.com/Mokto/paikata/commit/19932e34eebf401cc079f6638cc24ba538bd8b10))
* **report:** write large JSON and SARIF reports faster ([#227](https://github.com/Mokto/paikata/issues/227)) ([9248344](https://github.com/Mokto/paikata/commit/924834480a1d3e9de30ca1149ed8ff962dd176ac))
* start worker Trivy helper on first bundle job, not at readiness ([#229](https://github.com/Mokto/paikata/issues/229)) ([42ee414](https://github.com/Mokto/paikata/commit/42ee414eb4929abde4cd0ab90814cef24e137649))
* start worker Trivy helper only when a job requests configuration ([#237](https://github.com/Mokto/paikata/issues/237)) ([e7fd359](https://github.com/Mokto/paikata/commit/e7fd35931ba4ce84a47907dc54afd036ef680dd7))
* stream worker SBOM staging and large gzip archive layers ([#231](https://github.com/Mokto/paikata/issues/231)) ([67adb2e](https://github.com/Mokto/paikata/commit/67adb2ee91eb38f2618352852f89e8ecf4b53dbe))
* strip symbols from the Rust executable copied into the runtime image ([#238](https://github.com/Mokto/paikata/issues/238)) ([75a47d2](https://github.com/Mokto/paikata/commit/75a47d2602b014503f9e3412df2da32987bd38be))
* **worker:** return startup memory while the Trivy helper idles ([#224](https://github.com/Mokto/paikata/issues/224)) ([c4d91b9](https://github.com/Mokto/paikata/commit/c4d91b901e5900ce9cbeed00fb2a8c90c8dfbee4))

## [0.20.0](https://github.com/Mokto/paikata/compare/v0.19.0...v0.20.0) (2026-12-18)


### Features

* **deps:** read Yarn 4 locks and unpinned requirements natively ([#192](https://github.com/Mokto/paikata/issues/192)) ([da90c16](https://github.com/Mokto/paikata/commit/da90c16122ac4e0d78772d8c9e2db965674cd1c7))
* **sbom:** recheck npm supplements, uppercase names and pnpm peer sets natively ([#199](https://github.com/Mokto/paikata/issues/199)) ([8270bfc](https://github.com/Mokto/paikata/commit/8270bfca07a9da17cd0bcb0f6538bdb46d80f958))


### Bug Fixes

* **cloud:** treat an absent Azure Key Vault purge protection setting as off ([#197](https://github.com/Mokto/paikata/issues/197)) ([79b4098](https://github.com/Mokto/paikata/commit/79b4098e9b7ab35f59e81d333a43065b0e803c6b))
* **iac:** parse Dockerfiles that mention ignore natively ([#203](https://github.com/Mokto/paikata/issues/203)) ([34cbce9](https://github.com/Mokto/paikata/commit/34cbce9f9a51a4ac8020ea2d693b8758772db7b8))


### Performance Improvements

* run more Go files natively: conversions, generic calls, typed receivers, branch merges, import aliases ([#193](https://github.com/Mokto/paikata/issues/193)) ([0879ed3](https://github.com/Mokto/paikata/commit/0879ed370e7f97bea3149ee68701135fd22718c2))

## [0.19.0](https://github.com/Mokto/paikata/compare/v0.18.0...v0.19.0) (2026-12-18)


### Features

* **deps:** merge the edges of duplicate npm installations ([#184](https://github.com/Mokto/paikata/issues/184)) ([57739da](https://github.com/Mokto/paikata/commit/57739da1d644a506d798b00d1680ca0659ffcc22))
* evaluate more Dockerfiles and npm/pnpm locks natively instead of via Trivy ([#182](https://github.com/Mokto/paikata/issues/182)) ([a290f20](https://github.com/Mokto/paikata/commit/a290f20cc51eeb5473eaede74b2198a96d274a80))
* **iac:** evaluate Terraform in Rust instead of paikata-decode ([#185](https://github.com/Mokto/paikata/issues/185)) ([7b851c5](https://github.com/Mokto/paikata/commit/7b851c542dc592694cb567a3d31900d75c59e4de))


### Bug Fixes

* **deps:** read uppercase npm names and count the package budget across the tree ([#187](https://github.com/Mokto/paikata/issues/187)) ([f0146c6](https://github.com/Mokto/paikata/commit/f0146c6db6fdcdc6b321d3a50afaa6f72a1b6a09))
* **deps:** treat Maven src/test/projects and src/test/resources-* as test data ([#189](https://github.com/Mokto/paikata/issues/189)) ([cd0548e](https://github.com/Mokto/paikata/commit/cd0548e7e9d831d888430a14025a5f74144f507b))
* **iac:** keep IaC results when Trivy cannot place or evaluate a file ([#191](https://github.com/Mokto/paikata/issues/191)) ([20416d3](https://github.com/Mokto/paikata/commit/20416d3e4827a4a2da76463a2364bad69a62753c))
* keep native Go, PHP, Ruby and Rust policies when a repository has shell scripts or non-ASCII file names ([#186](https://github.com/Mokto/paikata/issues/186)) ([62dfeab](https://github.com/Mokto/paikata/commit/62dfeab06136d2069fab0ce7c2e9feeea54393da))
* **sbom:** drop dangling dependency keys when writing CycloneDX, as Trivy does ([#188](https://github.com/Mokto/paikata/issues/188)) ([1cc438c](https://github.com/Mokto/paikata/commit/1cc438c9344a0f4b420e15700395afd1802056b7))
* **sbom:** name the files behind an incomplete directory inventory ([#190](https://github.com/Mokto/paikata/issues/190)) ([ade1d71](https://github.com/Mokto/paikata/commit/ade1d71970aab5b45ec6c4b87fff8e8fd46ac459))


### Performance Improvements

* pass Opengrep fallback files explicitly up to an argv size limit instead of 256 files ([#195](https://github.com/Mokto/paikata/issues/195)) ([3193876](https://github.com/Mokto/paikata/commit/3193876eee30c4cceccb929ebf29a366e77868ec))

## [0.18.0](https://github.com/Mokto/paikata/compare/v0.17.1...v0.18.0) (2026-12-18)


### Features

* **deps:** check NuGet packages and saved inventories in Rust ([#178](https://github.com/Mokto/paikata/issues/178)) ([d209b07](https://github.com/Mokto/paikata/commit/d209b07ed929892eb7a993bde65a0b3529902662))
* **deps:** resolve Maven versions from mirrored parents and BOMs and ignore Gradle build tools ([#181](https://github.com/Mokto/paikata/issues/181)) ([0beb343](https://github.com/Mokto/paikata/commit/0beb343843e870a7a452b9cb8dad7653801b6f9b))
* **kubernetes:** evaluate PSA, live clusters, manifests and Dockerfiles natively in Rust ([#175](https://github.com/Mokto/paikata/issues/175)) ([ceb99bc](https://github.com/Mokto/paikata/commit/ceb99bc990e7f4ecb4084b073f5047e0de9a7601))


### Bug Fixes

* **tests:** let the image user read the mounted PSA reference helper ([#180](https://github.com/Mokto/paikata/issues/180)) ([9cd422a](https://github.com/Mokto/paikata/commit/9cd422ae355bca84896a07aa10bf7ea7b7bd633c))

## [0.17.1](https://github.com/Mokto/paikata/compare/v0.17.0...v0.17.1) (2026-12-18)


### Bug Fixes

* stop unreviewed YAML and JSON from exhausting the Trivy manifest review budget ([#172](https://github.com/Mokto/paikata/issues/172)) ([ece9927](https://github.com/Mokto/paikata/commit/ece99270b3fc203f11da951c38b3af7bd5704a49))


### Performance Improvements

* speed up native Git history secret screening by about 17% ([#173](https://github.com/Mokto/paikata/issues/173)) ([f276656](https://github.com/Mokto/paikata/commit/f276656c57abbc80eb9d34cee7143a124642d4dc))

## [0.17.0](https://github.com/Mokto/paikata/compare/v0.16.0...v0.17.0) (2026-12-18)


### Features

* report scopes that only skipped named files in skipped_scopes ([#169](https://github.com/Mokto/paikata/issues/169)) ([483f42d](https://github.com/Mokto/paikata/commit/483f42d2bb0abc8a248f1b477d8b7cfc644621f0))
* scan Git history only for commits added since a covered base ([#171](https://github.com/Mokto/paikata/issues/171)) ([5ba6cfb](https://github.com/Mokto/paikata/commit/5ba6cfb1a1c0174962cd56876256d7f957a4981b))

## [0.16.0](https://github.com/Mokto/paikata/compare/v0.15.1...v0.16.0) (2026-12-17)


### Features

* **deps:** extract packages, match offline advisories and recheck CycloneDX in Rust ([#165](https://github.com/Mokto/paikata/issues/165)) ([39291eb](https://github.com/Mokto/paikata/commit/39291eb7db6c82abd1740eeed146b2ac261d1065))

## [0.15.1](https://github.com/Mokto/paikata/compare/v0.15.0...v0.15.1) (2026-12-17)


### Bug Fixes

* **deps:** keep unlocked scaffolding templates from failing dependency coverage ([#158](https://github.com/Mokto/paikata/issues/158)) ([ddf7446](https://github.com/Mokto/paikata/commit/ddf7446f5370577c6d26b798a8a98ad4933c922b))
* **deps:** keep unresolvable test fixtures from failing dependency coverage ([#157](https://github.com/Mokto/paikata/issues/157)) ([158beff](https://github.com/Mokto/paikata/commit/158beffe3774d2a6d9b1538bbc7583a2798df0d0))
* **deps:** treat commit-pinned Hex and SwiftPM Git entries as resolved ([#153](https://github.com/Mokto/paikata/issues/153)) ([ba6850d](https://github.com/Mokto/paikata/commit/ba6850d6d62e55f49656f2dbc2b43474a66f13f3))
* **sast:** read Opengrep reports that contain raw target bytes ([#155](https://github.com/Mokto/paikata/issues/155)) ([67a06e0](https://github.com/Mokto/paikata/commit/67a06e07a620f7b7fd78b0107430b51ffdd66f6f))
* **sast:** repair shell, Ruby and platform C++ syntax Opengrep rejects ([#159](https://github.com/Mokto/paikata/issues/159)) ([7f17667](https://github.com/Mokto/paikata/commit/7f176679872c527b4611c827bab66e8629bdb617))


### Performance Improvements

* **sast:** analyze PHP policies natively with bounded Opengrep fallback ([#156](https://github.com/Mokto/paikata/issues/156)) ([044eb53](https://github.com/Mokto/paikata/commit/044eb535734de4d94fe5ba7bcf5234b82581e49b))
* **sast:** analyze Ruby policies natively with bounded Opengrep fallback ([#163](https://github.com/Mokto/paikata/issues/163)) ([3c79359](https://github.com/Mokto/paikata/commit/3c793597f59e5cd5ec8b9737f54be05be0ed0a00))
* **sast:** run all 21 Go policies natively with bounded Opengrep fallback ([#160](https://github.com/Mokto/paikata/issues/160)) ([d4d5fbc](https://github.com/Mokto/paikata/commit/d4d5fbc1faba826bb54ed566f408d26c5817bfce))

## [0.15.0](https://github.com/Mokto/paikata/compare/v0.14.0...v0.15.0) (2026-12-17)


### Features

* **sast:** link Python flows across imported helpers, Django URL captures and FastAPI dependencies ([#141](https://github.com/Mokto/paikata/issues/141)) ([00b6157](https://github.com/Mokto/paikata/commit/00b6157739feae5852efecb1cbef2405054e28cb))
* **sast:** link Python service flows, REST framework, Pydantic and Flask Blueprint routes, SQL interpolation and local receivers ([#144](https://github.com/Mokto/paikata/issues/144)) ([3688727](https://github.com/Mokto/paikata/commit/3688727ef12a1a22bc8eb9e443632ec70c6308c3))
* **sast:** run Rust policies natively and tighten Cargo dependency evidence ([#147](https://github.com/Mokto/paikata/issues/147)) ([028141b](https://github.com/Mokto/paikata/commit/028141be01465976f4c38f7c993b6692bdf6eccf))


### Performance Improvements

* **sast:** screen JavaScript and TypeScript files with a bounded Oxc parse ([#142](https://github.com/Mokto/paikata/issues/142)) ([2b7ac0a](https://github.com/Mokto/paikata/commit/2b7ac0ac60608123eafabc71e3234bae81ee56b1))
* **secrets:** screen working-tree files natively before Gitleaks verification ([#148](https://github.com/Mokto/paikata/issues/148)) ([c079a1f](https://github.com/Mokto/paikata/commit/c079a1f57c37406161e5893a66057a6598cd252e))

## [0.14.0](https://github.com/Mokto/paikata/compare/v0.13.0...v0.14.0) (2026-12-17)


### Features

* **cloud:** flag Hetzner backup and public exposure settings ([#134](https://github.com/Mokto/paikata/issues/134)) ([269808a](https://github.com/Mokto/paikata/commit/269808aee393ec1812248c908dfb65aa8a6934d3))
* share one bounded Ruff parse across Python SAST, PyPI reachability and setup.py ([#138](https://github.com/Mokto/paikata/issues/138)) ([eb44911](https://github.com/Mokto/paikata/commit/eb44911b9f1f44e60c6ce6f945fc195a22569d87))


### Bug Fixes

* **sast:** restore Python findings and check parity across 20 repos ([#137](https://github.com/Mokto/paikata/issues/137)) ([cfb33c7](https://github.com/Mokto/paikata/commit/cfb33c7d47972f5aa8ce8fd296a190c1155d7adf))


### Performance Improvements

* **sast:** run all JavaScript and TypeScript policies natively ([#139](https://github.com/Mokto/paikata/issues/139)) ([20812a6](https://github.com/Mokto/paikata/commit/20812a638f7f64005123f4880b85d415b85503d5))
* **sast:** speed up all 45 Python checks and reuse parses for PyPI ([#136](https://github.com/Mokto/paikata/issues/136)) ([3bb7ede](https://github.com/Mokto/paikata/commit/3bb7edec7c28040064ac325f701b8f7484117004))

## [0.13.0](https://github.com/Mokto/paikata/compare/v0.12.0...v0.13.0) (2026-12-16)


### Features

* move the scanner into an engine crate with native providers, a parity harness and an Opengrep-checked JS corpus ([#131](https://github.com/Mokto/paikata/issues/131)) ([2ab1d35](https://github.com/Mokto/paikata/commit/2ab1d35fe0e67b0c21c8b2bcd46d1b77ad2d2715))

## [0.12.0](https://github.com/Mokto/paikata/compare/v0.11.0...v0.12.0) (2026-12-16)


### Features

* record sampled scan memory metrics ([#132](https://github.com/Mokto/paikata/issues/132)) ([bb8a728](https://github.com/Mokto/paikata/commit/bb8a7287696d66c8cdedd9bfa7428067bf0bf53e))
* treat allowlist and path containment checks as sanitizers ([79d156c](https://github.com/Mokto/paikata/commit/79d156c34002f649a581a9230364aff40fa32baa))


### Bug Fixes

* **deps:** check pip pins in conda environment files against PyPI advisories ([d44bb1d](https://github.com/Mokto/paikata/commit/d44bb1deb6d20de6dee6388630ab8ec097fc2fc7))
* **deps:** lock gemspecs that a Bundler PATH source loads from its subdirectories ([e368cbf](https://github.com/Mokto/paikata/commit/e368cbf751b54789a55004fced35045621ae37c8))
* **deps:** resolve NuGet project references and exact or lock-resolved project file versions ([68b38a6](https://github.com/Mokto/paikata/commit/68b38a6704e14ed356d1541a684d8a1252b34cc2))
* **deps:** treat uv workspace members with dynamic versions as project code ([7ec9143](https://github.com/Mokto/paikata/commit/7ec9143296d117ee1b07419c9b186de0009cdfa1))
* keep C# and Ruby allowlist guards from clearing unchecked values ([bc7c6e6](https://github.com/Mokto/paikata/commit/bc7c6e63d2b87777a8becbd149fab5af222b008f))
* keep the natively evaluated JavaScript taint rules unchanged ([8dc3870](https://github.com/Mokto/paikata/commit/8dc387006b90146d93fc3fa5dfae1039afa5ffcb))

## [0.11.0](https://github.com/Mokto/paikata/compare/v0.10.0...v0.11.0) (2026-12-16)


### Features

* accept shallow pull request bundles that reach the merge base ([#128](https://github.com/Mokto/paikata/issues/128)) ([b7d31b6](https://github.com/Mokto/paikata/commit/b7d31b6912876bf69ab1e4055a396c5d37b22954))
* follow C# request data through methods in the same file ([614f8f7](https://github.com/Mokto/paikata/commit/614f8f710889c18f574196a77c4b0e5e91ac2242))


### Bug Fixes

* **deps:** keep pnpm npm aliases and optional importer dependencies direct and linked ([f782c83](https://github.com/Mokto/paikata/commit/f782c83c406154b7d199e7b2568a05419c01ee2c))
* **deps:** report Cabal packages without a freeze file as unlocked ([4fc776b](https://github.com/Mokto/paikata/commit/4fc776bc409332b7a96ec3bbfd7fd35a861b28ea))
* **deps:** report Git-sourced packages as unsupported, not missing advisory data ([2412c58](https://github.com/Mokto/paikata/commit/2412c58e933e535b096ebecef3f57b3c5ea39f18))
* **deps:** report LuaRocks rockspecs and Apache Ivy files instead of skipping them ([3cb56e1](https://github.com/Mokto/paikata/commit/3cb56e1b089122f7e2b75f3281a6cdeed4bafa2f))
* **deps:** report unlocked Elixir, Erlang, Swift, Dart, Julia, Crystal, Mill and Bower declarations instead of skipping them ([538b607](https://github.com/Mokto/paikata/commit/538b6077798fbcd3a07c398514a820dae28cd3b9))
* **deps:** skip local editable projects in pip requirements files ([075fd39](https://github.com/Mokto/paikata/commit/075fd39714afecd5c1ec2b5c90099ab9568d50ed))
* **deps:** treat bun.lock file: and link: entries inside the repository as project code ([8fb9deb](https://github.com/Mokto/paikata/commit/8fb9deb3e13adffa73a4cfbaf584fc1aa2b348e5))
* **reachability:** parse NUL bytes in strings and import types after as or satisfies ([1477c6e](https://github.com/Mokto/paikata/commit/1477c6ec82d15d99df936d7b03a1dcffe115b6cc))


### Performance Improvements

* **sast:** evaluate the JavaScript taint policies natively with Opengrep's results ([#129](https://github.com/Mokto/paikata/issues/129)) ([d5fede2](https://github.com/Mokto/paikata/commit/d5fede296a8dbb45b3269cacc8ee95f60b7149fe))

## [0.10.0](https://github.com/Mokto/paikata/compare/v0.9.0...v0.10.0) (2026-12-15)


### Features

* name oversized source files behind an incomplete sast scope ([c976ee7](https://github.com/Mokto/paikata/commit/c976ee73e21c5ce4790e1a84254ff0d8919b6624))


### Bug Fixes

* **deps:** skip Gradle scripts without declarations and local npm paths, and report binary bun.lockb as unsupported ([32c1b8d](https://github.com/Mokto/paikata/commit/32c1b8d257d229405a4524f3476ed7af16cecb1c))
* **reachability:** blank variance annotations after a const modifier and a comment ([38c1d5c](https://github.com/Mokto/paikata/commit/38c1d5c7765672a507b7f984229a6a0dac3c6ed6))
* **reachability:** find variance annotations after comments in type parameter lists ([c6ee4bb](https://github.com/Mokto/paikata/commit/c6ee4bb0b7b7d8ccadcf07c8be487dfd7d094e13))
* **reachability:** parse TypeScript variance annotations and long unions or operator chains ([957f4c3](https://github.com/Mokto/paikata/commit/957f4c33885d419415eab8debc004b1bd1fa16d4))
* **sast:** recover Drizzle-style import types and implicit for loops, and accept Helm template parse errors ([#121](https://github.com/Mokto/paikata/issues/121)) ([a63b6f0](https://github.com/Mokto/paikata/commit/a63b6f0eef2691b6bc0ea2b77d492de4f3ca44dc))
* **sast:** skip all of Opengrep's built-in ignored directories in the Perl analysis ([d39457e](https://github.com/Mokto/paikata/commit/d39457e705cb074a9fe8a6ce3782e7eb5b1c4bee))

## [0.9.0](https://github.com/Mokto/paikata/compare/v0.8.0...v0.9.0) (2026-12-15)


### Features

* **remediation:** name installed packages that block direct npm, gem and Poetry upgrades ([88039a9](https://github.com/Mokto/paikata/commit/88039a9c786f0f8b591bcaa0cfcf6884e705997d))
* select PR scan checks from the changed paths instead of falling back to a full scan ([#119](https://github.com/Mokto/paikata/issues/119)) ([ad1a881](https://github.com/Mokto/paikata/commit/ad1a881cc723326cbfb614ca38103872718c5591))


### Bug Fixes

* **ci:** move latest from the newest release tag instead of the main tip ([c7dbe7f](https://github.com/Mokto/paikata/commit/c7dbe7f6878578973da11e27a550f250699da41b))
* **deps:** read Bundler gems.rb and gems.locked, and name lockfiles without an advisory source ([5c5b312](https://github.com/Mokto/paikata/commit/5c5b31232075f84b1d3ef16c9378f95ea2786652))
* **deps:** read Deno lock entries with resolved peers and lock Deno workspace members ([0c106e5](https://github.com/Mokto/paikata/commit/0c106e5a39de982e3adf3d6d11f9021cdf84f6c1))
* **deps:** report opam package files as unsupported instead of skipping them ([5a5a6dc](https://github.com/Mokto/paikata/commit/5a5a6dccd02fc2810bb7ad5190ca150770909c50))
* **deps:** treat unpinned requirements frozen by a sibling requirements.txt as resolved ([e92469a](https://github.com/Mokto/paikata/commit/e92469a0eeb2c1eda5d16ae40f6c3885411555af))
* **reachability:** parse Go new(expr) and name the source files behind an incomplete scope ([0f8aee9](https://github.com/Mokto/paikata/commit/0f8aee966bdc390c1012b0373ec097b702d9c264))

## [0.8.0](https://github.com/Mokto/paikata/compare/v0.7.0...v0.8.0) (2026-12-15)


### Features

* Bundler manifest compatibility and blocking parents from Gemfile.lock ([#112](https://github.com/Mokto/paikata/issues/112)) ([5b252d3](https://github.com/Mokto/paikata/commit/5b252d30bff72a2b0beb55ee71527741efbb1632))
* Cargo manifest compatibility and virtual workspace dependency fixes ([#109](https://github.com/Mokto/paikata/issues/109)) ([43e5b9a](https://github.com/Mokto/paikata/commit/43e5b9a573b80cf3467e57dd4c800dec715397e1))
* **deps:** name lockfiles OSV-Scanner could not extract ([530e9c0](https://github.com/Mokto/paikata/commit/530e9c0830ffc771296fe5f4a443c83da090fe9e))
* detect command, format string, memory and TLS flaws in C, C++ and shell ([87cb0af](https://github.com/Mokto/paikata/commit/87cb0afa9dea1375c8e2334d578eca0aa6d863fc))
* detect injection, deserialization and ASP.NET misconfiguration in C# ([#115](https://github.com/Mokto/paikata/issues/115)) ([e5a5c38](https://github.com/Mokto/paikata/commit/e5a5c38e72653aa6bec45697f90912d069160210))
* detect injection, deserialization and Rails misconfiguration in Ruby ([#108](https://github.com/Mokto/paikata/issues/108)) ([98bf242](https://github.com/Mokto/paikata/commit/98bf2421875d0b088a3af6597379a8bf5b19edb5))
* name lockfiles whose entries have no checkable version or coordinate ([0be9256](https://github.com/Mokto/paikata/commit/0be925691515ff91f4eb9b2ddf55e7037d407333))
* name the dependency files behind an incomplete deps scope ([d5f0534](https://github.com/Mokto/paikata/commit/d5f05343dacefd682e56fe85ae58c415cc51de89))
* name the source files behind an incomplete sast scope ([7138ce4](https://github.com/Mokto/paikata/commit/7138ce49e28e8788f13fb2d9f08c82899e021c51))
* Poetry and uv manifest compatibility and Poetry blocking parents ([#114](https://github.com/Mokto/paikata/issues/114)) ([c4af4dc](https://github.com/Mokto/paikata/commit/c4af4dc386c19e9359ce5051d13cebc45ab4d8d9))


### Bug Fixes

* **deps:** inventory and match Yarn npm aliases as the installed package ([eac092a](https://github.com/Mokto/paikata/commit/eac092a4c559d3a321bde427a5774e00b6f0ca6b))
* **deps:** report versionless registry packages as unresolved, not unsupported ([dff06d7](https://github.com/Mokto/paikata/commit/dff06d71077b9018d4eb293b2298c885e58a14bb))
* **deps:** treat workspace references, Bundler path gems and vendor/cache as locked ([52bd37d](https://github.com/Mokto/paikata/commit/52bd37dae700e7d833a0c849f6fb1c059866fad0))
* **history:** report history incomplete when commits or files in the scanned range are missing ([74968b5](https://github.com/Mokto/paikata/commit/74968b56ac06f8134b44ec5be447753cc685cffe))
* **iac:** don't mark oversized non-Kubernetes YAML as a review gap ([f7a56a7](https://github.com/Mokto/paikata/commit/f7a56a748bed17d2a5c42c3cca09ba95d6ab2ac2))
* **reachability:** accept typed styled-components templates and blank typeof import type arguments ([6d7bb62](https://github.com/Mokto/paikata/commit/6d7bb62b37d965e65c71a6d04c9f136ce82de1d1))
* **reachability:** recover JSX reserved-word attributes, bare ampersands and type-only star re-exports ([42198c2](https://github.com/Mokto/paikata/commit/42198c2d9f5eb9f0d105708c8bc3dbf7772e4937))
* **reachability:** skip Yarn's vendored release and Plug'n'Play loader ([305119a](https://github.com/Mokto/paikata/commit/305119a5cd19a709b1aa0c2b2e6fc5bf5ee7dfc0))
* recover TypeScript generic call signatures separated by doc comments ([4deda7f](https://github.com/Mokto/paikata/commit/4deda7f57d58c8411b77101fc0ba67e9f8d04e8c))
* resolve npm, Bun, pnpm and uv workspace members through the root lockfile ([ef0932f](https://github.com/Mokto/paikata/commit/ef0932f4fa598b0fa23397c3780a1fd58a079942))
* **sast:** recover Dockerfiles with empty ARG defaults and ignore unmatchable YAML parse errors ([f79b756](https://github.com/Mokto/paikata/commit/f79b75664b7cb9bb6de98b379390445d2baf698d))
* skip import-free oversized sources in reachability and lock Cargo path crates ([7d3d03e](https://github.com/Mokto/paikata/commit/7d3d03e391e76124144867f524662525c34fc78f))


### Performance Improvements

* **sast:** anchor Java and Kotlin request annotations and Python legacy TLS constants ([f743ded](https://github.com/Mokto/paikata/commit/f743ded58b63dec55b21487dde3faa1604dd249c))
* **sast:** anchor request-taint, logging and Function policies so Opengrep skips files that cannot match ([8d20e84](https://github.com/Mokto/paikata/commit/8d20e849931b307da0a1924b53542c2632719441))

## [0.7.0](https://github.com/Mokto/paikata/compare/v0.6.0...v0.7.0) (2026-12-15)


### Features

* add automatic dependency usage evidence, issue IDs and coverage diagnostics ([#3](https://github.com/Mokto/paikata/issues/3)) ([c6d965c](https://github.com/Mokto/paikata/commit/c6d965c84138bdf6b8c1e7113a76478cbb6297d0))
* add hosted repository scanner with isolated runners and signed GHCR releases ([#2](https://github.com/Mokto/paikata/issues/2)) ([6035165](https://github.com/Mokto/paikata/commit/6035165d47be732a3a030270c1929bddc95b7630))
* analyse Perl source natively with tree-sitter-perl ([#86](https://github.com/Mokto/paikata/issues/86)) ([1d426c1](https://github.com/Mokto/paikata/commit/1d426c1928e13a97decc55e2905d9c602543030e))
* check declared manifests, more package-manager lockfiles and Perl Carton snapshots without hiding unsupported inputs ([#81](https://github.com/Mokto/paikata/issues/81)) ([308639f](https://github.com/Mokto/paikata/commit/308639f89e55c9c1db31639f6fe17e0d91ae414b))
* Composer upgrade candidates for v-prefixed releases with manifest and parent checks ([#102](https://github.com/Mokto/paikata/issues/102)) ([d1a3c60](https://github.com/Mokto/paikata/commit/d1a3c604d744756921e9c26d1e8d0ca94251248e))
* cover remaining parseable Kubernetes examples natively ([#28](https://github.com/Mokto/paikata/issues/28)) ([91e3896](https://github.com/Mokto/paikata/commit/91e38964424bef608620e47a6435a6034acbfd8b))
* detect injection, archive, crypto and server flaws in Go ([#95](https://github.com/Mokto/paikata/issues/95)) ([a44c95a](https://github.com/Mokto/paikata/commit/a44c95a81e3d3a4959aafae1f47f546ef2eebadc))
* detect injection, deserialization and configuration flaws in PHP ([#87](https://github.com/Mokto/paikata/issues/87)) ([7262d14](https://github.com/Mokto/paikata/commit/7262d14ee6bb2dc7cc4014154bf5de2279a1da09))
* detect injection, deserialization, crypto and framework flaws in Python ([#84](https://github.com/Mokto/paikata/issues/84)) ([d32c8a7](https://github.com/Mokto/paikata/commit/d32c8a7b05234ca2fd29e3f8796b21286fae680c))
* detect injection, deserialization, XXE and security configuration flaws in Java and Kotlin ([#88](https://github.com/Mokto/paikata/issues/88)) ([45e1627](https://github.com/Mokto/paikata/commit/45e1627c42e30edb12669006e3f06ec32af704de))
* detect injection, XSS, crypto and configuration flaws in JavaScript and TypeScript ([#78](https://github.com/Mokto/paikata/issues/78)) ([43e78cb](https://github.com/Mokto/paikata/commit/43e78cb0c4357f25ae7294ddab066ccb72dd7725))
* evaluate Kubernetes workloads, Services and multi-document YAML natively ([#20](https://github.com/Mokto/paikata/issues/20)) ([c7a0453](https://github.com/Mokto/paikata/commit/c7a04531d9aadddb949fb11601b5ce60e3d80e47))
* flag explicit public network settings in saved cloud exports ([#30](https://github.com/Mokto/paikata/issues/30)) ([03aaa46](https://github.com/Mokto/paikata/commit/03aaa462601e321c2bb16d05190079ffb7a1796a))
* match cpanfile main-module pins and installed Carton trees against CPANSA ([#82](https://github.com/Mokto/paikata/issues/82)) ([45e4fe5](https://github.com/Mokto/paikata/commit/45e4fe54a5864562f99b4ad63cf2d37e430db0e1))
* match RustSec function requirements and conservative Python fallback imports ([#29](https://github.com/Mokto/paikata/issues/29)) ([c2476e0](https://github.com/Mokto/paikata/commit/c2476e06efbb551c372746814307504b6180800d))
* name npm parents that block transitive upgrade candidates ([#59](https://github.com/Mokto/paikata/issues/59)) ([2c1ed04](https://github.com/Mokto/paikata/commit/2c1ed04734909b6a53104a2ad4ae4ffca13acc9a))
* read Bazel Maven locks and literal deps.edn, Leiningen and sbt dependencies ([#91](https://github.com/Mokto/paikata/issues/91)) ([b2922bb](https://github.com/Mokto/paikata/commit/b2922bb1931c144c29295015d0ac8c7e2aba893b))
* read literal setup.py requirements and PEP 508 extras in pyproject pins ([#98](https://github.com/Mokto/paikata/issues/98)) ([4a9fb70](https://github.com/Mokto/paikata/commit/4a9fb7005f000176537839ce1322d4c51a228c9b))
* read pixi, conda-lock and Gleam lockfiles ([#94](https://github.com/Mokto/paikata/issues/94)) ([4a667e6](https://github.com/Mokto/paikata/commit/4a667e64e67ddf01cba5be225cec5ddbc3e2e844))
* report whether npm upgrade candidates fit the declared range ([#15](https://github.com/Mokto/paikata/issues/15)) ([90a83ac](https://github.com/Mokto/paikata/commit/90a83ac8c4c8eb8b262cbf2f93d287c87304917c))
* review Hetzner Cloud server, volume and load balancer exports for protection settings ([#74](https://github.com/Mokto/paikata/issues/74)) ([b919a61](https://github.com/Mokto/paikata/commit/b919a610516d5d92e3eff9303098e1deb6ef0139))
* scan only changed source files for pull requests with --diff-base ([#63](https://github.com/Mokto/paikata/issues/63)) ([7ac4ee7](https://github.com/Mokto/paikata/commit/7ac4ee7195c02d0cf210e5148e5f1720b0764d04))
* scan OpenShift DeploymentConfigs and report malformed configs separately ([#16](https://github.com/Mokto/paikata/issues/16)) ([fee7b96](https://github.com/Mokto/paikata/commit/fee7b962344c2766eaa2413bc0e9f4d8e99b2b57))
* scan supported Dockerfiles and literal Terraform natively with Trivy fallback ([#34](https://github.com/Mokto/paikata/issues/34)) ([41a02e7](https://github.com/Mokto/paikata/commit/41a02e758873f9d1243d80e499f63e33ca14a003))
* scan supported Kubernetes files natively in mixed repositories and close the parity tracker on match ([#31](https://github.com/Mokto/paikata/issues/31)) ([8d0efef](https://github.com/Mokto/paikata/commit/8d0efefb803dc24d3cdf8391bef40a66b7d217e0))
* scan Terraform across ten providers natively with pinned Trivy fallback ([#38](https://github.com/Mokto/paikata/issues/38)) ([ae60116](https://github.com/Mokto/paikata/commit/ae601162ffb42acd4ce3f06c928a4145d447eeb2))
* static usage evidence for Composer dependencies ([#100](https://github.com/Mokto/paikata/issues/100)) ([e7851c5](https://github.com/Mokto/paikata/commit/e7851c5f3b0de960bb7a5731e0afb593aa18558b))
* upgrade Trivy to 0.77.0 and widen native Kubernetes coverage ([#27](https://github.com/Mokto/paikata/issues/27)) ([6ab4301](https://github.com/Mokto/paikata/commit/6ab4301a45f954edd4c5bf8f6a32b0536b94aceb))


### Bug Fixes

* accept partial and prerelease npm ranges and scope file links so more upgrade candidates get parent guidance ([#83](https://github.com/Mokto/paikata/issues/83)) ([b354d90](https://github.com/Mokto/paikata/commit/b354d904da8fa545e8e2f47971bdb2733ce15a42))
* check installed npm peer constraints and spaced comparators so more upgrade candidates get parent guidance ([#79](https://github.com/Mokto/paikata/issues/79)) ([03ee95d](https://github.com/Mokto/paikata/commit/03ee95d18f8634cc9dbab8149cfc9c0b2c329907))
* close four usage evidence gaps found by a second held-out benchmark ([#45](https://github.com/Mokto/paikata/issues/45)) ([3df3a6c](https://github.com/Mokto/paikata/commit/3df3a6c38e6ac998eefc7fb8ebe4d6f82c0ce739))
* detect release commits by comparing the manifest across the push ([#104](https://github.com/Mokto/paikata/issues/104)) ([e746d82](https://github.com/Mokto/paikata/commit/e746d82241039bdb059ece38d51a751940d9c1be))
* evaluate all remaining Terraform policies natively and retry Opengrep download ([#52](https://github.com/Mokto/paikata/issues/52)) ([e9dedf8](https://github.com/Mokto/paikata/commit/e9dedf83913c599b94a05b80bc597bf1383beba7))
* expose crates.io lockfile packages as standard CycloneDX components ([#54](https://github.com/Mokto/paikata/issues/54)) ([98e015b](https://github.com/Mokto/paikata/commit/98e015b57db284786724df2f985f63d1614fa0ca))
* isolate aliased and bundled npm installations so unrelated upgrade candidates still get parent guidance ([#66](https://github.com/Mokto/paikata/issues/66)) ([91a872b](https://github.com/Mokto/paikata/commit/91a872b069eeba7a2c6fa1a9c9acfc7e61080ab6))
* isolate npm alias override replacements and installed workspace metadata so more upgrade candidates get parent guidance ([#77](https://github.com/Mokto/paikata/issues/77)) ([72ed1f9](https://github.com/Mokto/paikata/commit/72ed1f99ccb16364792c99342f26c45bdc73aef5))
* isolate npm root overrides so unrelated upgrade candidates still get parent guidance ([#72](https://github.com/Mokto/paikata/issues/72)) ([32757ab](https://github.com/Mokto/paikata/commit/32757abfe6cb119d410262c6f2562a7d92adfa83))
* keep deps incomplete on SBOM rechecks when lockfile packages come from Git ([#93](https://github.com/Mokto/paikata/issues/93)) ([94596eb](https://github.com/Mokto/paikata/commit/94596eb3ce2e7a8dd184a42b94a74bd6de53eb18))
* keep unpinned Python requirements in the inventory and report unresolved_python_version ([#51](https://github.com/Mokto/paikata/issues/51)) ([e9c0e89](https://github.com/Mokto/paikata/commit/e9c0e893046cb8529744ad7669d76e36364f6b10))
* list OSV-only lockfile packages as SBOM components, read requirements directories and flag unread dependency inputs ([#89](https://github.com/Mokto/paikata/issues/89)) ([bbebe84](https://github.com/Mokto/paikata/commit/bbebe84ee1228fb70c8fc4a95f7e42f3041fe9ff))
* lock the shared cargo registry cache mount between parallel Rust stages ([#65](https://github.com/Mokto/paikata/issues/65)) ([0455b88](https://github.com/Mokto/paikata/commit/0455b88677eef924c40770024f7158150ff41992))
* name prerelease npm parents as blockers when checking upgrade candidates ([#96](https://github.com/Mokto/paikata/issues/96)) ([d00a814](https://github.com/Mokto/paikata/commit/d00a81486763e7f3287f06aa19fc27316d919833))
* replace chunks_exact with as_chunks to satisfy Rust 1.100 clippy ([#101](https://github.com/Mokto/paikata/issues/101)) ([0fb3ab8](https://github.com/Mokto/paikata/commit/0fb3ab8f8708d2eb0016c0d03ff81e5ddc91e7ee))
* report AWS-0346 for Terraform wildcard resources that Trivy's IAM adapter turns into arrays ([#56](https://github.com/Mokto/paikata/issues/56)) ([31dd08a](https://github.com/Mokto/paikata/commit/31dd08ab4ee5948561b17249432bb1c641e25a64))
* resolve nine dependency usage evidence gaps in the development benchmark ([#26](https://github.com/Mokto/paikata/issues/26)) ([9537bf6](https://github.com/Mokto/paikata/commit/9537bf657dc14fcdc4cdfbeb782e8628caa0b300))
* run ZAP passive scanning single-threaded so web scans keep every alert ([#103](https://github.com/Mokto/paikata/issues/103)) ([addac7d](https://github.com/Mokto/paikata/commit/addac7d722d5c5501489665f1caf81300a4cf798))
* separate direct and nested npm versions of the same package so transitive parent guidance still applies ([#75](https://github.com/Mokto/paikata/issues/75)) ([4896d90](https://github.com/Mokto/paikata/commit/4896d9014c072753671084b8760d66cf2de9da6c))
* upgrade candidates for four-part, two-part and Maven .Final versions ([#106](https://github.com/Mokto/paikata/issues/106)) ([ea84027](https://github.com/Mokto/paikata/commit/ea84027488303f6b8e8caf4b4ba5ae966281f057))


### Performance Improvements

* bound native JS/TS script selection instead of falling back past 128 scripts ([#47](https://github.com/Mokto/paikata/issues/47)) ([93be666](https://github.com/Mokto/paikata/commit/93be6661cee0838a94aa1d4c2fd4244108c3b4ef))
* evaluate independent Terraform configurations natively and run fallback roots concurrently ([#48](https://github.com/Mokto/paikata/issues/48)) ([4aa9a1e](https://github.com/Mokto/paikata/commit/4aa9a1e6fe3d2eff23f54bd313d3e7208b8aab5f))
* evaluate JavaScript and TypeScript policies natively for small checkouts with Opengrep fallback ([#41](https://github.com/Mokto/paikata/issues/41)) ([13b2460](https://github.com/Mokto/paikata/commit/13b24607e8e63e07794d46e591ca029acb782e8c))
* evaluate local Terraform modules natively and skip redundant manifest review ([#42](https://github.com/Mokto/paikata/issues/42)) ([4cebf8a](https://github.com/Mokto/paikata/commit/4cebf8a613e06df823c734e2fb61591b26982841))
* evaluate nested JavaScript and TypeScript scripts natively with Opengrep fallback ([#50](https://github.com/Mokto/paikata/issues/50)) ([8bd1c8a](https://github.com/Mokto/paikata/commit/8bd1c8a6bac3f9397c6241b29eea2304d5e4cd27))
* evaluate shared Terraform modules and root outputs natively with per-root states ([#60](https://github.com/Mokto/paikata/issues/60)) ([d4460bb](https://github.com/Mokto/paikata/commit/d4460bb0879b9a16f566cd37d89ae35254be8c6e))
* extract Terraform count and for_each references once per attribute when ordering blocks ([#71](https://github.com/Mokto/paikata/issues/71)) ([bca1581](https://github.com/Mokto/paikata/commit/bca15810ca0cb5ebd7ed10d490d8ff1692291a8d))
* fall back to Opengrep per JavaScript and TypeScript file instead of per language group ([#43](https://github.com/Mokto/paikata/issues/43)) ([3cfbdcf](https://github.com/Mokto/paikata/commit/3cfbdcfec8729e555eb6485ecaaa0ade88d3312d))
* index Gitleaks keywords and OSV advisories by package name in the scanner image ([#40](https://github.com/Mokto/paikata/issues/40)) ([a70d845](https://github.com/Mokto/paikata/commit/a70d845a64d4e42553036e2ddd50f67478381e83))
* pass Opengrep the remaining files after native exclusions and widen the TypeScript helper pass ([#68](https://github.com/Mokto/paikata/issues/68)) ([c7f65b2](https://github.com/Mokto/paikata/commit/c7f65b281be31068073bcceb141ca6b32a9c8f0b))
* report direct TypeScript constructor matches natively and rule out more large files before Opengrep ([#73](https://github.com/Mokto/paikata/issues/73)) ([345414d](https://github.com/Mokto/paikata/commit/345414d3ff35cdbd65952f2b327d58c32a6b7dd3))
* run isolated Terraform registry calls natively and reuse manifest review in mixed trees ([#67](https://github.com/Mokto/paikata/issues/67)) ([4d3ccfa](https://github.com/Mokto/paikata/commit/4d3ccfa52fe18360375080b3d49b8038945246e2))
* run Opengrep alongside IaC and batch TypeScript repair rescans ([#39](https://github.com/Mokto/paikata/issues/39)) ([fb7e0f5](https://github.com/Mokto/paikata/commit/fb7e0f584feebc71711a75764d35b0690a5a9f12))
* run small Opengrep workloads on one job instead of the full CPU budget ([#46](https://github.com/Mokto/paikata/issues/46)) ([46b2547](https://github.com/Mokto/paikata/commit/46b25474a7d0b82f08d812075876a9070f0e4b85))
* select Opengrep rule groups from discovered languages and skip empty scans ([#37](https://github.com/Mokto/paikata/issues/37)) ([8539b93](https://github.com/Mokto/paikata/commit/8539b9301c3002bac110ef3e5d92426c0ae98070))
* shrink the scanner runtime image and cut TypeScript parser work ([#62](https://github.com/Mokto/paikata/issues/62)) ([c56742e](https://github.com/Mokto/paikata/commit/c56742e7b685105865c6dbd1d796acfa8034637b))
* skip duplicate JS/TS parsing before Opengrep fallback and size the parallel Opengrep minor heap ([#55](https://github.com/Mokto/paikata/issues/55)) ([10c3e75](https://github.com/Mokto/paikata/commit/10c3e7576809f815f3674475e69e659f488bf548))
* skip Opengrep parsing of large TypeScript files that cannot match using a pinned-grammar Rust helper ([#58](https://github.com/Mokto/paikata/issues/58)) ([d7da0a1](https://github.com/Mokto/paikata/commit/d7da0a1c43526486d6d0f5abd4f51062b21c4373))
* split IaC decoding into a lean helper and skip it when no manifests exist ([#36](https://github.com/Mokto/paikata/issues/36)) ([a9c2416](https://github.com/Mokto/paikata/commit/a9c241646f5639d170f27194a5c9b8e155365f2a))
* start history earlier and recheck saved inventories in warm workers ([#33](https://github.com/Mokto/paikata/issues/33)) ([6cef321](https://github.com/Mokto/paikata/commit/6cef3212358b99132beda1bf9f6758322fe349fa))
* start source policy checks after IaC without waiting for Gitleaks ([#24](https://github.com/Mokto/paikata/issues/24)) ([c30af62](https://github.com/Mokto/paikata/commit/c30af622e1aae460a02ce194d734bea373394151))

## [0.6.0](https://github.com/Mokto/paikata/compare/v0.5.0...v0.6.0) (2026-12-15)


### Features

* name npm parents that block transitive upgrade candidates ([#59](https://github.com/Mokto/paikata/issues/59)) ([2c1ed04](https://github.com/Mokto/paikata/commit/2c1ed04734909b6a53104a2ad4ae4ffca13acc9a))
* review Hetzner Cloud server, volume and load balancer exports for protection settings ([#74](https://github.com/Mokto/paikata/issues/74)) ([b919a61](https://github.com/Mokto/paikata/commit/b919a610516d5d92e3eff9303098e1deb6ef0139))
* scan only changed source files for pull requests with --diff-base ([#63](https://github.com/Mokto/paikata/issues/63)) ([7ac4ee7](https://github.com/Mokto/paikata/commit/7ac4ee7195c02d0cf210e5148e5f1720b0764d04))


### Bug Fixes

* evaluate all remaining Terraform policies natively and retry Opengrep download ([#52](https://github.com/Mokto/paikata/issues/52)) ([e9dedf8](https://github.com/Mokto/paikata/commit/e9dedf83913c599b94a05b80bc597bf1383beba7))
* expose crates.io lockfile packages as standard CycloneDX components ([#54](https://github.com/Mokto/paikata/issues/54)) ([98e015b](https://github.com/Mokto/paikata/commit/98e015b57db284786724df2f985f63d1614fa0ca))
* isolate aliased and bundled npm installations so unrelated upgrade candidates still get parent guidance ([#66](https://github.com/Mokto/paikata/issues/66)) ([91a872b](https://github.com/Mokto/paikata/commit/91a872b069eeba7a2c6fa1a9c9acfc7e61080ab6))
* isolate npm alias override replacements and installed workspace metadata so more upgrade candidates get parent guidance ([#77](https://github.com/Mokto/paikata/issues/77)) ([72ed1f9](https://github.com/Mokto/paikata/commit/72ed1f99ccb16364792c99342f26c45bdc73aef5))
* isolate npm root overrides so unrelated upgrade candidates still get parent guidance ([#72](https://github.com/Mokto/paikata/issues/72)) ([32757ab](https://github.com/Mokto/paikata/commit/32757abfe6cb119d410262c6f2562a7d92adfa83))
* keep unpinned Python requirements in the inventory and report unresolved_python_version ([#51](https://github.com/Mokto/paikata/issues/51)) ([e9c0e89](https://github.com/Mokto/paikata/commit/e9c0e893046cb8529744ad7669d76e36364f6b10))
* lock the shared cargo registry cache mount between parallel Rust stages ([#65](https://github.com/Mokto/paikata/issues/65)) ([0455b88](https://github.com/Mokto/paikata/commit/0455b88677eef924c40770024f7158150ff41992))
* report AWS-0346 for Terraform wildcard resources that Trivy's IAM adapter turns into arrays ([#56](https://github.com/Mokto/paikata/issues/56)) ([31dd08a](https://github.com/Mokto/paikata/commit/31dd08ab4ee5948561b17249432bb1c641e25a64))
* separate direct and nested npm versions of the same package so transitive parent guidance still applies ([#75](https://github.com/Mokto/paikata/issues/75)) ([4896d90](https://github.com/Mokto/paikata/commit/4896d9014c072753671084b8760d66cf2de9da6c))


### Performance Improvements

* bound native JS/TS script selection instead of falling back past 128 scripts ([#47](https://github.com/Mokto/paikata/issues/47)) ([93be666](https://github.com/Mokto/paikata/commit/93be6661cee0838a94aa1d4c2fd4244108c3b4ef))
* evaluate independent Terraform configurations natively and run fallback roots concurrently ([#48](https://github.com/Mokto/paikata/issues/48)) ([4aa9a1e](https://github.com/Mokto/paikata/commit/4aa9a1e6fe3d2eff23f54bd313d3e7208b8aab5f))
* evaluate nested JavaScript and TypeScript scripts natively with Opengrep fallback ([#50](https://github.com/Mokto/paikata/issues/50)) ([8bd1c8a](https://github.com/Mokto/paikata/commit/8bd1c8a6bac3f9397c6241b29eea2304d5e4cd27))
* evaluate shared Terraform modules and root outputs natively with per-root states ([#60](https://github.com/Mokto/paikata/issues/60)) ([d4460bb](https://github.com/Mokto/paikata/commit/d4460bb0879b9a16f566cd37d89ae35254be8c6e))
* extract Terraform count and for_each references once per attribute when ordering blocks ([#71](https://github.com/Mokto/paikata/issues/71)) ([bca1581](https://github.com/Mokto/paikata/commit/bca15810ca0cb5ebd7ed10d490d8ff1692291a8d))
* pass Opengrep the remaining files after native exclusions and widen the TypeScript helper pass ([#68](https://github.com/Mokto/paikata/issues/68)) ([c7f65b2](https://github.com/Mokto/paikata/commit/c7f65b281be31068073bcceb141ca6b32a9c8f0b))
* report direct TypeScript constructor matches natively and rule out more large files before Opengrep ([#73](https://github.com/Mokto/paikata/issues/73)) ([345414d](https://github.com/Mokto/paikata/commit/345414d3ff35cdbd65952f2b327d58c32a6b7dd3))
* run isolated Terraform registry calls natively and reuse manifest review in mixed trees ([#67](https://github.com/Mokto/paikata/issues/67)) ([4d3ccfa](https://github.com/Mokto/paikata/commit/4d3ccfa52fe18360375080b3d49b8038945246e2))
* shrink the scanner runtime image and cut TypeScript parser work ([#62](https://github.com/Mokto/paikata/issues/62)) ([c56742e](https://github.com/Mokto/paikata/commit/c56742e7b685105865c6dbd1d796acfa8034637b))
* skip duplicate JS/TS parsing before Opengrep fallback and size the parallel Opengrep minor heap ([#55](https://github.com/Mokto/paikata/issues/55)) ([10c3e75](https://github.com/Mokto/paikata/commit/10c3e7576809f815f3674475e69e659f488bf548))
* skip Opengrep parsing of large TypeScript files that cannot match using a pinned-grammar Rust helper ([#58](https://github.com/Mokto/paikata/issues/58)) ([d7da0a1](https://github.com/Mokto/paikata/commit/d7da0a1c43526486d6d0f5abd4f51062b21c4373))

## [0.5.0](https://github.com/Mokto/paikata/compare/v0.4.0...v0.5.0) (2026-12-14)


### Features

* scan Terraform across ten providers natively with pinned Trivy fallback ([#38](https://github.com/Mokto/paikata/issues/38)) ([ae60116](https://github.com/Mokto/paikata/commit/ae601162ffb42acd4ce3f06c928a4145d447eeb2))


### Bug Fixes

* close four usage evidence gaps found by a second held-out benchmark ([#45](https://github.com/Mokto/paikata/issues/45)) ([3df3a6c](https://github.com/Mokto/paikata/commit/3df3a6c38e6ac998eefc7fb8ebe4d6f82c0ce739))


### Performance Improvements

* evaluate JavaScript and TypeScript policies natively for small checkouts with Opengrep fallback ([#41](https://github.com/Mokto/paikata/issues/41)) ([13b2460](https://github.com/Mokto/paikata/commit/13b24607e8e63e07794d46e591ca029acb782e8c))
* evaluate local Terraform modules natively and skip redundant manifest review ([#42](https://github.com/Mokto/paikata/issues/42)) ([4cebf8a](https://github.com/Mokto/paikata/commit/4cebf8a613e06df823c734e2fb61591b26982841))
* fall back to Opengrep per JavaScript and TypeScript file instead of per language group ([#43](https://github.com/Mokto/paikata/issues/43)) ([3cfbdcf](https://github.com/Mokto/paikata/commit/3cfbdcfec8729e555eb6485ecaaa0ade88d3312d))
* index Gitleaks keywords and OSV advisories by package name in the scanner image ([#40](https://github.com/Mokto/paikata/issues/40)) ([a70d845](https://github.com/Mokto/paikata/commit/a70d845a64d4e42553036e2ddd50f67478381e83))
* run Opengrep alongside IaC and batch TypeScript repair rescans ([#39](https://github.com/Mokto/paikata/issues/39)) ([fb7e0f5](https://github.com/Mokto/paikata/commit/fb7e0f584feebc71711a75764d35b0690a5a9f12))
* run small Opengrep workloads on one job instead of the full CPU budget ([#46](https://github.com/Mokto/paikata/issues/46)) ([46b2547](https://github.com/Mokto/paikata/commit/46b25474a7d0b82f08d812075876a9070f0e4b85))

## [0.4.0](https://github.com/Mokto/paikata/compare/v0.3.0...v0.4.0) (2026-12-14)


### Features

* scan supported Dockerfiles and literal Terraform natively with Trivy fallback ([#34](https://github.com/Mokto/paikata/issues/34)) ([41a02e7](https://github.com/Mokto/paikata/commit/41a02e758873f9d1243d80e499f63e33ca14a003))


### Performance Improvements

* split IaC decoding into a lean helper and skip it when no manifests exist ([#36](https://github.com/Mokto/paikata/issues/36)) ([a9c2416](https://github.com/Mokto/paikata/commit/a9c241646f5639d170f27194a5c9b8e155365f2a))

## [0.3.0](https://github.com/Mokto/paikata/compare/v0.2.0...v0.3.0) (2026-12-14)


### Features

* cover remaining parseable Kubernetes examples natively ([#28](https://github.com/Mokto/paikata/issues/28)) ([91e3896](https://github.com/Mokto/paikata/commit/91e38964424bef608620e47a6435a6034acbfd8b))
* evaluate Kubernetes workloads, Services and multi-document YAML natively ([#20](https://github.com/Mokto/paikata/issues/20)) ([c7a0453](https://github.com/Mokto/paikata/commit/c7a04531d9aadddb949fb11601b5ce60e3d80e47))
* flag explicit public network settings in saved cloud exports ([#30](https://github.com/Mokto/paikata/issues/30)) ([03aaa46](https://github.com/Mokto/paikata/commit/03aaa462601e321c2bb16d05190079ffb7a1796a))
* match RustSec function requirements and conservative Python fallback imports ([#29](https://github.com/Mokto/paikata/issues/29)) ([c2476e0](https://github.com/Mokto/paikata/commit/c2476e06efbb551c372746814307504b6180800d))
* report whether npm upgrade candidates fit the declared range ([#15](https://github.com/Mokto/paikata/issues/15)) ([90a83ac](https://github.com/Mokto/paikata/commit/90a83ac8c4c8eb8b262cbf2f93d287c87304917c))
* scan OpenShift DeploymentConfigs and report malformed configs separately ([#16](https://github.com/Mokto/paikata/issues/16)) ([fee7b96](https://github.com/Mokto/paikata/commit/fee7b962344c2766eaa2413bc0e9f4d8e99b2b57))
* scan supported Kubernetes files natively in mixed repositories and close the parity tracker on match ([#31](https://github.com/Mokto/paikata/issues/31)) ([8d0efef](https://github.com/Mokto/paikata/commit/8d0efefb803dc24d3cdf8391bef40a66b7d217e0))
* upgrade Trivy to 0.77.0 and widen native Kubernetes coverage ([#27](https://github.com/Mokto/paikata/issues/27)) ([6ab4301](https://github.com/Mokto/paikata/commit/6ab4301a45f954edd4c5bf8f6a32b0536b94aceb))


### Bug Fixes

* resolve nine dependency usage evidence gaps in the development benchmark ([#26](https://github.com/Mokto/paikata/issues/26)) ([9537bf6](https://github.com/Mokto/paikata/commit/9537bf657dc14fcdc4cdfbeb782e8628caa0b300))


### Performance Improvements

* start history earlier and recheck saved inventories in warm workers ([#33](https://github.com/Mokto/paikata/issues/33)) ([6cef321](https://github.com/Mokto/paikata/commit/6cef3212358b99132beda1bf9f6758322fe349fa))
* start source policy checks after IaC without waiting for Gitleaks ([#24](https://github.com/Mokto/paikata/issues/24)) ([c30af62](https://github.com/Mokto/paikata/commit/c30af622e1aae460a02ce194d734bea373394151))

## [0.2.0](https://github.com/Mokto/paikata/compare/v0.1.0...v0.2.0) (2026-12-14)


### Features

* add automatic dependency usage evidence, issue IDs and coverage diagnostics ([#3](https://github.com/Mokto/paikata/issues/3)) ([c6d965c](https://github.com/Mokto/paikata/commit/c6d965c84138bdf6b8c1e7113a76478cbb6297d0))
* add hosted repository scanner with isolated runners and signed GHCR releases ([#2](https://github.com/Mokto/paikata/issues/2)) ([6035165](https://github.com/Mokto/paikata/commit/6035165d47be732a3a030270c1929bddc95b7630))
