# Changelog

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
