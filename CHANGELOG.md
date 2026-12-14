# Changelog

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
