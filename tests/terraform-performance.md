# Terraform scan measurements

Local Linux arm64 containers, `41a02e7` (PR #34) → candidate. These are
offline snapshots, not production throughput estimates. The 500-resource
case and the mixed-provider controls avoided full Trivy and reduced IaC
time. The two-file unsupported case and all three public repositories still
used full Trivy. **There was no native Terraform acceleration on those
public snapshots.**

## Method

- Same Git bundles, three CPUs, 3 GiB, GOMAXPROCS=3, read-only advisory
  snapshots, no network, identical scanner versions. One synthetic commit
  per bundle, **no upstream history**. Public snapshots used the regular
  files from the archives, not builds or initialized Terraform projects.
- Five one-shot `run` jobs and five warm `worker` jobs per input and image
  using [the bundle harness](bundles.py), one fresh container per mode.
  Cold means a new scanner process, not an empty filesystem cache. p95 is
  the maximum of five, sensitive to first-use costs and host load. The
  final candidate was measured after the baseline, not randomized.
  Startup is a single observation per worker, separate from request latency.
- Verified report digests across repeats, images and modes. The harness
  recorded the two expected digests and allowed removal of Trivy's **empty**
  `.aqua/cache` and `.aqua` directories before its scratch assertion.
  No files were exempted. The candidate disables this module cache.
  CPU is cgroup CPU per job. Peak is cgroup memory including file cache
  across the whole container, not process RSS. ¹ RSS columns are the
  maximum **idle** worker/helper RSS samples between jobs, not peaks during
  analysis. IaC runs concurrently with other stages.
- All 400 jobs completed. The tables include only the 38 input/mode pairs
  with byte-identical JSON and SARIF across both images and modes. The
  excluded AWS snapshot exposed a baseline difference described below.

## Inputs and fallback

`small` is one EFS file system; `smalldocker` adds a literal Dockerfile.
`large` is 500 EFS resources in ten files. Each provider row uses its
[fail file](../fixtures/terraform/fail); `mixed` combines all ten (133
resources), and `all` adds a Dockerfile and a Pod. `unsupported` uses a
negated variable in one of two files. `arg` is a variable Dockerfile base
without Terraform.

Separate CLI probes traced full config invocations and skipped files.
Of 19 Terraform inputs (199 files, counting each benchmark case separately),
native handling rose from 2 inputs / 2 files to 15 inputs / 42 files.
Full Terraform fallback fell from 17/19 to 4/19. Including the Docker-only
control, full config ran on 18/20 → 5/20 inputs. The intentionally repetitive
synthetic cases are not a prevalence sample.

| Public input | Revision | Terraform files |
| --- | --- | ---: |
| publicaws: terraform-aws-modules/terraform-aws-s3-bucket | `65413ddedcd584e8e7601bc72792a827ec773c23` | 105 |
| publicgcp: terraform-google-modules/terraform-google-cloud-storage | `c7effc0be0f4de78ae45d8d9d426f8478cc397ca` | 20 |
| publicazure: Azure/terraform-azurerm-vnet | `042b225e3d7e2e26cea6633eeacc6b022420815e` | 30 |

## Regressions and limitations

- The unsupported two-file configuration previously bypassed decoding.
  It now pays for a decoder attempt before falling back. Warm median IaC
  time rose from 27 to 53 ms and job latency from 148 to 236 ms. The
  public Azure snapshot also regressed (cold median 1,052 → 1,107 ms,
  warm 855 → 878 ms). Small inputs can also consume more memory; see the
  mixed Docker/EFS and individual provider rows. Differences in unrelated
  stages and worker startup indicate host variation. Do not attribute
  whole-job differences to the Terraform evaluator alone.
- Building rule metadata once avoids loading policy sources on every
  decode. A lone Dockerfile with a variable base can skip the decoder.
  Trivy formats the entire parser filesystem to derive metadata keys;
  a constant identity for the single isolated filesystem avoids repeatedly
  formatting the source for every node.
- **publicaws is excluded from comparisons.** The baseline reported 77
  findings cold and 76 warm. A bucket name derived from `basename(path.cwd)`
  triggered AWS-0320 only in the hidden one-shot temp directory. A fixed
  virtual working directory preserves that finding and both candidate
  report digests match the baseline one-shot digests. Candidate wall time
  was 1,596/1,878 ms cold and 1,282/1,322 ms warm (median/p95).

## Results

### Cold jobs

| Input | Wall ms median/p95 | CPU ms median/p95 | IaC ms median/p95 | Peak MiB |
| --- | ---: | ---: | ---: | ---: |
| small | 182/595 → 94/101 | 444/817 → 270/275 | 42/461 → 26/30 | 231 → 107 |
| smalldocker | 208/255 → 204/206 | 401/410 → 264/277 | 41/47 → 26/30 | 99 → 113 |
| arg | 400/412 → 346/373 | 656/666 → 573/586 | 330/345 → 282/309 | 138 → 138 |
| unsupported | 499/547 → 455/490 | 649/722 → 657/677 | 322/354 → 323/336 | 139 → 139 |
| large | 932/958 → 286/295 | 1074/1106 → 358/375 | 702/726 → 44/46 | 157 → 136 |
| mixed | 781/802 → 288/299 | 950/986 → 356/379 | 544/574 → 44/49 | 168 → 143 |
| all | 869/1067 → 284/287 | 1076/1292 → 345/378 | 630/822 → 47/51 | 178 → 107 |
| aws | 648/718 → 137/151 | 947/1101 → 365/402 | 516/609 → 40/50 | 140 → 110 |
| azurerm | 528/783 → 106/116 | 811/1202 → 292/310 | 438/666 → 28/37 | 145 → 110 |
| google | 471/582 → 106/108 | 721/885 → 274/287 | 378/484 → 28/34 | 138 → 120 |
| digitalocean | 777/856 → 92/97 | 1166/1306 → 255/280 | 654/716 → 23/26 | 333 → 115 |
| kubernetes | 582/593 → 94/97 | 924/940 → 264/266 | 478/493 → 26/28 | 131 → 105 |
| opc | 733/1023 → 93/96 | 1118/1423 → 254/267 | 614/870 → 25/28 | 128 → 125 |
| github | 708/783 → 98/127 | 1067/1196 → 280/375 | 591/654 → 26/44 | 139 → 107 |
| nifcloud | 618/764 → 95/101 | 960/1169 → 259/262 | 510/648 → 26/33 | 133 → 130 |
| openstack | 743/768 → 94/96 | 1114/1180 → 255/272 | 605/623 → 23/26 | 147 → 109 |
| cloudstack | 676/699 → 95/99 | 1067/1089 → 262/268 | 562/587 → 27/28 | 138 → 154 |
| publicgcp | 995/1030 → 646/656 | 1538/1624 → 970/1002 | 687/745 → 410/422 | 154 → 146 |
| publicazure | 1052/1179 → 1107/1244 | 1563/1725 → 1671/1842 | 808/933 → 869/997 | 185 → 181 |

### Warm jobs

| Input | Wall ms median/p95 | CPU ms median/p95 | IaC ms median/p95 | Peak MiB | Startup ms | Idle RSS MiB¹ |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| small | 148/170 → 94/99 | 401/435 → 254/274 | 38/46 → 25/32 | 210 → 197 | 470 → 260 | 4/186 → 4/166 |
| smalldocker | 174/291 → 149/201 | 326/447 → 256/266 | 36/58 → 23/29 | 198 → 186 | 380 → 254 | 4/167 → 4/165 |
| arg | 164/176 → 104/116 | 389/407 → 272/308 | 63/72 → 28/33 | 214 → 216 | 331 → 250 | 4/195 → 4/198 |
| unsupported | 148/151 → 236/253 | 261/270 → 320/354 | 27/29 → 53/70 | 218 → 240 | 252 → 248 | 4/195 → 4/204 |
| large | 666/704 → 287/313 | 751/780 → 350/437 | 437/464 → 46/54 | 297 → 245 | 290 → 318 | 4/238 → 4/186 |
| mixed | 498/516 → 292/295 | 613/621 → 367/383 | 256/281 → 47/59 | 305 → 237 | 295 → 253 | 4/240 → 4/181 |
| all | 557/638 → 292/312 | 665/781 → 385/394 | 321/387 → 50/53 | 275 → 198 | 313 → 268 | 4/244 → 4/169 |
| aws | 261/295 → 134/302 | 517/542 → 364/405 | 158/189 → 38/43 | 227 → 188 | 367 → 497 | 4/219 → 4/162 |
| azurerm | 212/290 → 105/118 | 438/569 → 287/313 | 131/182 → 27/31 | 227 → 180 | 436 → 276 | 4/220 → 4/156 |
| google | 281/292 → 99/106 | 532/586 → 268/275 | 164/177 → 25/26 | 217 → 185 | 354 → 247 | 4/205 → 4/164 |
| digitalocean | 196/208 → 92/93 | 465/476 → 260/262 | 87/99 → 23/26 | 208 → 209 | 410 → 263 | 4/188 → 4/174 |
| kubernetes | 190/208 → 94/95 | 454/493 → 265/266 | 79/91 → 25/28 | 206 → 231 | 433 → 252 | 4/193 → 4/201 |
| opc | 201/282 → 92/97 | 437/472 → 252/267 | 80/97 → 23/27 | 186 → 206 | 443 → 250 | 4/164 → 4/169 |
| github | 239/277 → 93/98 | 521/567 → 263/268 | 124/133 → 24/28 | 216 → 215 | 567 → 261 | 4/196 → 4/177 |
| nifcloud | 223/252 → 102/114 | 515/526 → 270/335 | 107/130 → 24/33 | 201 → 227 | 448 → 249 | 4/186 → 4/176 |
| openstack | 236/255 → 93/101 | 536/555 → 257/274 | 102/121 → 23/25 | 216 → 231 | 578 → 262 | 4/197 → 4/194 |
| cloudstack | 198/200 → 103/117 | 462/477 → 289/319 | 85/87 → 28/34 | 203 → 230 | 443 → 260 | 4/185 → 4/197 |
| publicgcp | 518/641 → 401/424 | 897/1174 → 673/725 | 239/303 → 147/176 | 297 → 294 | 530 → 280 | 4/220 → 4/213 |
| publicazure | 855/904 → 878/926 | 1389/1454 → 1386/1439 | 613/653 → 635/688 | 337 → 319 | 256 → 304 | 4/263 → 4/265 |
