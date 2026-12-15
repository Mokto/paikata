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

## Fallback follow-up

Baseline `ae60116` (merged #38) → native expression and module changes.
This reruns both images with the same scheduling and decoder split; the
earlier #34 timings are not the baseline here. Same limits, architecture,
offline feeds and one-commit bundles as above. Seven jobs per image, input
and mode, baseline then candidate in separate containers. The harness
recorded report digests with its normal scratch checks. All **308 jobs**
completed without OOM or partial results. JSON and SARIF were byte-identical
across both images, modes and repetitions for each input. p95 is the
slowest of seven. Worker startup median across 11 workers per image was
250 → 249 ms, separate from the warm job measurements. Peak is cgroup
memory including cache; idle RSS is sampled separately as above.

Separate CLI probes counted `config` and `manifests` calls and checked file
exclusions. Native Terraform coverage rose from **3/11 to 6/11 inputs**
(21 → 29 of 190 `.tf` files). The second manifest pass ran on 8 → 3 inputs.
These counts include synthetic controls, not a population estimate.

- **Negation** is the old two-file `unsupported` case. It now runs natively.
  Warm median IaC time fell from 45 to 16 ms; wall time fell from 92 to 82 ms.
- **API Gateway** replaces the second file with an unsupported stage.
  This still runs Trivy. Reusing the decoder's syntax review reduced warm
  median IaC time from 46 to 18 ms, with a smaller wall change (84 → 80 ms).
- **Local module** uses [the linked fixtures](../fixtures/terraform/expressions/linked),
  including a child, outputs, network rules, bucket IAM and a variable file.
  **S3 backend** is the complete public HashiCorp Education
  [S3 remote state tutorial](https://github.com/hashicorp-education/learn-terraform-s3-remote-state/tree/f752dd7a68afca735603aadf9c6e35277f5e5170).
  Both avoided full Trivy. Cold medians fell substantially; warm job medians
  rose 4 and 2 ms despite lower CPU and IaC times. Other stages overlap.
- **AWS tutorial** is the complete public [getting started example](https://github.com/hashicorp-education/learn-terraform-get-started-aws/tree/3f8aeea8095ebad0cc0e5c32efb8c5ea4a9fc090).
  Data sources and an external module still require Trivy. Only the extra
  manifest pass was eliminated.
- **All three original public module repositories still fell back.** They
  include unsupported data sources and other manifests, so they still need
  the separate review. There is no consistent speedup here. Warm Azure
  regressed 590 → 643 ms and cold GCP 446 → 480 ms. Cold small-job p95 rose
  85 → 89 ms. The small samples do not isolate host variation.

### Cold jobs after #38

| Input | Wall ms median/p95 | IaC ms median/p95 | CPU ms median/p95 | Peak MiB |
| --- | ---: | ---: | ---: | ---: |
| small | 83/85 → 82/89 | 14/17 → 16/32 | 244/260 → 246/248 | 123 → 121 |
| negation | 335/364 → 78/88 | 329/350 → 15/27 | 613/725 → 239/245 | 483 → 122 |
| API Gateway | 305/335 → 300/304 | 297/328 → 291/298 | 599/620 → 590/602 | 144 → 158 |
| local module | 317/355 → 184/245 | 306/349 → 21/24 | 625/652 → 284/324 | 166 → 123 |
| S3 backend | 309/346 → 124/177 | 300/337 → 16/20 | 615/626 → 257/271 | 141 → 118 |
| large | 250/255 → 252/285 | 39/40 → 38/40 | 370/381 → 370/384 | 153 → 135 |
| all | 252/283 → 245/256 | 39/43 → 38/40 | 367/381 → 361/385 | 139 → 126 |
| AWS tutorial | 314/352 → 296/310 | 308/342 → 288/303 | 630/645 → 614/634 | 165 → 169 |
| publicazure | 868/935 → 833/867 | 856/922 → 822/854 | 1565/1685 → 1551/1580 | 253 → 255 |
| publicgcp | 446/481 → 480/503 | 433/467 → 464/491 | 972/990 → 981/1032 | 269 → 249 |
| publicaws | 1220/1277 → 1262/1287 | 1195/1258 → 1242/1270 | 2412/2524 → 2454/2580 | 445 → 353 |

### Warm jobs after #38

| Input | Wall ms median/p95 | IaC ms median/p95 | CPU ms median/p95 | Peak MiB | Startup ms | Idle RSS MiB¹ |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| small | 84/100 → 82/90 | 16/18 → 16/26 | 249/299 → 243/254 | 219 → 206 | 267 → 249 | 4/163 → 4/181 |
| negation | 92/99 → 82/91 | 45/71 → 16/29 | 278/280 → 243/255 | 216 → 228 | 257 → 250 | 4/172 → 4/193 |
| API Gateway | 84/140 → 80/91 | 46/81 → 18/23 | 288/338 → 253/266 | 220 → 202 | 248 → 246 | 4/170 → 4/172 |
| local module | 183/190 → 187/236 | 46/53 → 18/23 | 313/348 → 275/298 | 232 → 222 | 250 → 245 | 4/199 → 4/185 |
| S3 backend | 129/206 → 131/190 | 46/51 → 17/30 | 303/339 → 274/331 | 228 → 209 | 250 → 248 | 4/182 → 4/162 |
| large | 258/287 → 257/282 | 39/41 → 39/41 | 370/380 → 366/381 | 236 → 252 | 252 → 248 | 4/168 → 4/172 |
| all | 246/263 → 249/254 | 38/44 → 39/43 | 370/428 → 360/379 | 226 → 228 | 248 → 253 | 4/164 → 4/167 |
| AWS tutorial | 132/213 → 127/208 | 49/85 → 24/29 | 303/370 → 267/323 | 229 → 240 | 258 → 255 | 4/189 → 4/205 |
| publicazure | 590/670 → 643/668 | 580/653 → 627/654 | 1234/1402 → 1361/1406 | 365 → 371 | 246 → 254 | 4/264 → 4/268 |
| publicgcp | 299/354 → 298/305 | 161/184 → 175/227 | 661/685 → 671/697 | 363 → 350 | 246 → 247 | 4/231 → 4/226 |
| publicaws | 1084/1143 → 1106/1148 | 1065/1122 → 1088/1128 | 2375/2584 → 2391/2565 | 398 → 403 | 247 → 254 | 4/272 → 4/271 |

## Independent configurations

Baseline `4cebf8a` (merged #42) → configuration grouping, bounded iteration
and concurrent fallback. Same offline Linux arm64 setup as above: three CPUs,
3 GiB, GOMAXPROCS=3, read-only snapshots, identical single-commit bundles
without upstream history. No customer data. Nine jobs per input, mode and
image, separate containers, baseline first. The harness recorded the expected
report digests; all **432 jobs** completed without partial scopes or OOM.
Both JSON and SARIF matched byte for byte across repetitions, images and
modes. Separate local scans matched forced Trivy on all 12 inputs.

**What ran natively.** CLI probes intercepted the helper's `config` arguments
and counted exact exclusions. Full native coverage went from 4 to 6 inputs,
partial from 0 to 2, and full fallback from 8 to 4. Trivy was still needed on
6/12 inputs. The native path handled 31 → 49 of 251 Terraform/OpenTofu
files. This sample includes purpose-built controls, not a population estimate.

- **Iteration:** the [two-file fixture](../fixtures/terraform/expressions/iteration)
  uses a region data block, computed count, a set of keys and dynamic ingress
  rules. Both files now run natively. Cold job median fell 346 → 98 ms.
- **Split:** the ten files of the large EFS control in ten independent
  directories, plus a separate OpenTofu root with an AMI data source.
  Only the latter requires Trivy. Warm median fell 664 → 254 ms, CPU
  1,041 → 409 ms, retaining all 501 findings.
- **Provider versioning:** the complete public HashiCorp Education
  [provider tutorial](https://github.com/hashicorp-education/learn-terraform-provider-versioning/tree/bc330b505f0b4b20a5e437d78dacc15978c2d6e4)
  now runs natively (2/2 files). Cold median fell 342 → 98 ms; warm median
  was unchanged and warm p95 rose 96 → 136 ms.
- **Dynamic credentials:** the complete public [multi-cloud tutorial](https://github.com/hashicorp-education/learn-terraform-dynamic-credentials/tree/d4051bd2bbebf6ef8f9eb8e8d84d696261aaf768)
  now handles the four Azure infrastructure files natively. Trivy still
  scanned the other 44 files. Warm wall time was essentially unchanged.
- **API Gateway and the original three public repositories** still require
  full Terraform fallback. The Azure examples share the same child, the GCP
  roots include unsupported resources or remote calls, and AWS includes
  file-reading functions. Do not attribute timing changes there to native
  coverage.

A CPU profile of 15 warm Trivy helper requests on the Azure snapshot put
53% of samples under submodule evaluation. The examples feed generated IDs
into repeated module evaluations. Raising the Go soft limit alone did not
improve Azure latency, so it remains unchanged. The fallback now evaluates
up to two roots concurrently, keeps policy evaluation ordered and discards
deferred diagnostics rather than buffering them across jobs.

**Variability and costs.** The host was shared with other workloads. Warm
Azure wall median fell 1,438 → 991 ms but cold rose 1,080 → 1,370 ms. Warm
AWS CPU rose 4,368 → 5,512 ms and small-job median rose 112 → 138 ms.
Worker startup median across 12 workers per image was 362 → 368 ms,
separate from warm jobs. p95 is the slowest of nine. Peak is cgroup memory
including cache; idle RSS is the maximum sampled worker/helper pair between
jobs, not peak process RSS. CPU is summed across the job's cgroup. Stages
overlap. These runs do not establish production capacity.

### Cold jobs after #42

| Input | Wall ms median/p95 | IaC ms median/p95 | CPU ms median/p95 | Peak MiB |
| --- | ---: | ---: | ---: | ---: |
| small | 149/176 → 118/179 | 27/35 → 22/27 | 424/460 → 345/365 | 102 → 114 |
| large | 273/291 → 246/274 | 45/53 → 39/49 | 440/552 → 401/426 | 175 → 160 |
| mixed | 274/293 → 280/331 | 46/52 → 45/58 | 436/452 → 450/533 | 137 → 141 |
| all | 261/286 → 256/279 | 44/62 → 44/52 | 432/480 → 422/430 | 134 → 132 |
| API Gateway | 414/516 → 452/514 | 404/482 → 441/502 | 785/932 → 823/895 | 155 → 185 |
| iteration | 346/378 → 98/118 | 339/371 → 19/23 | 673/702 → 295/323 | 136 → 106 |
| split | 965/1071 → 404/459 | 954/1057 → 394/444 | 1390/1552 → 802/931 | 231 → 234 |
| provider versioning | 342/464 → 98/108 | 334/456 → 30/69 | 659/1056 → 296/356 | 440 → 172 |
| dynamic credentials | 358/386 → 352/371 | 345/376 → 342/360 | 708/744 → 712/758 | 223 → 221 |
| publicazure | 1080/1598 → 1370/1734 | 1060/1578 → 1350/1710 | 1932/2775 → 3012/3805 | 248 → 240 |
| publicgcp | 1053/1210 → 839/954 | 1032/1185 → 821/934 | 2013/2240 → 1704/1943 | 257 → 256 |
| publicaws | 2343/2998 → 2105/2604 | 2310/2952 → 2076/2570 | 4538/5690 → 5000/6099 | 307 → 442 |

### Warm jobs after #42

| Input | Wall ms median/p95 | IaC ms median/p95 | CPU ms median/p95 | Peak MiB | Startup ms | Idle RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| small | 112/128 → 138/163 | 21/28 → 25/32 | 340/360 → 383/432 | 198 → 212 | 395 → 417 | 4/168 → 4/170 |
| large | 253/280 → 275/285 | 43/49 → 47/54 | 404/427 → 450/473 | 230 → 271 | 366 → 396 | 4/168 → 4/167 |
| mixed | 260/287 → 254/290 | 44/52 → 43/46 | 435/453 → 414/438 | 226 → 228 | 402 → 383 | 4/164 → 4/169 |
| all | 258/290 → 276/299 | 43/56 → 45/94 | 431/454 → 445/515 | 260 → 321 | 358 → 353 | 4/201 → 4/159 |
| API Gateway | 96/104 → 91/114 | 24/43 → 28/33 | 294/299 → 278/290 | 199 → 207 | 281 → 294 | 4/173 → 4/178 |
| iteration | 101/124 → 94/115 | 37/76 → 18/22 | 302/410 → 298/337 | 231 → 230 | 290 → 317 | 4/199 → 4/200 |
| split | 664/700 → 254/287 | 653/688 → 49/61 | 1041/1072 → 409/452 | 294 → 255 | 277 → 349 | 4/236 → 4/174 |
| provider versioning | 93/96 → 93/136 | 24/34 → 18/30 | 272/300 → 293/397 | 215 → 204 | 265 → 250 | 4/176 → 4/164 |
| dynamic credentials | 251/300 → 250/283 | 67/101 → 64/82 | 414/465 → 390/443 | 271 → 286 | 247 → 262 | 4/230 → 4/240 |
| publicazure | 1438/1548 → 991/1179 | 1411/1517 → 966/1154 | 2776/3011 → 2530/2925 | 413 → 601 | 570 → 663 | 4/269 → 4/270 |
| publicgcp | 499/513 → 445/495 | 374/444 → 316/381 | 1281/1364 → 1076/1280 | 358 → 384 | 418 → 542 | 4/227 → 4/240 |
| publicaws | 2097/2827 → 2153/2902 | 2067/2786 → 2080/2844 | 4368/6282 → 5512/7777 | 578 → 411 | 514 → 706 | 4/270 → 4/271 |

### Checking run order

Repeated the two size controls and four full fallbacks with the candidate
first, otherwise unchanged. The tables still read baseline → candidate.
All **216 additional jobs** completed and matched both report digests from
the first run. Startup medians across six workers were 260 → 295 ms.

Warm Azure improved in both orders (706 → 574 ms here), but cold Azure
changed direction, as did warm AWS and the small control. AWS consumed more
CPU in both modes in both runs. The large native control's warm median
rose in both runs (239 → 251 ms here). Peak cgroup memory varied widely,
including 778 → 375 MiB for warm Azure while idle helper RSS barely moved.
There is no uniform fallback speedup or memory reduction.

### Cold jobs, candidate first

| Input | Wall ms median/p95 | IaC ms median/p95 | CPU ms median/p95 | Peak MiB |
| --- | ---: | ---: | ---: | ---: |
| small | 100/272 → 85/98 | 19/223 → 17/33 | 301/619 → 261/294 | 201 → 107 |
| large | 271/308 → 282/301 | 42/67 → 42/56 | 410/535 → 425/470 | 152 → 208 |
| API Gateway | 359/385 → 336/482 | 350/377 → 330/470 | 685/692 → 650/820 | 155 → 152 |
| publicazure | 991/1164 → 755/802 | 979/1151 → 741/786 | 1718/1996 → 1702/1747 | 245 → 248 |
| publicgcp | 501/549 → 504/548 | 488/534 → 492/534 | 1071/1112 → 1054/1124 | 264 → 495 |
| publicaws | 1292/1534 → 1137/1394 | 1276/1516 → 1122/1373 | 2480/2835 → 2752/3281 | 305 → 303 |

### Warm jobs, candidate first

| Input | Wall ms median/p95 | IaC ms median/p95 | CPU ms median/p95 | Peak MiB | Startup ms | Idle RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| small | 107/211 → 90/118 | 21/44 → 16/25 | 323/416 → 265/363 | 354 → 209 | 614 → 296 | 4/178 → 4/180 |
| large | 239/248 → 251/286 | 32/40 → 39/41 | 329/392 → 356/401 | 264 → 323 | 258 → 363 | 4/167 → 4/185 |
| API Gateway | 82/89 → 81/90 | 20/33 → 19/29 | 252/274 → 249/263 | 230 → 233 | 251 → 249 | 4/173 → 4/193 |
| publicazure | 706/796 → 574/604 | 691/773 → 560/578 | 1456/1762 → 1509/1552 | 778 → 375 | 312 → 330 | 4/267 → 4/269 |
| publicgcp | 298/311 → 298/316 | 171/191 → 165/176 | 671/741 → 680/691 | 359 → 383 | 250 → 252 | 4/219 → 4/245 |
| publicaws | 1093/1208 → 964/1017 | 1075/1194 → 942/996 | 2354/2727 → 2500/2659 | 397 → 395 | 262 → 295 | 4/276 → 4/271 |

## Shared modules and root outputs

Baseline `31dd08a` (merged #56) → candidate on the same revision. Same
12 inputs as [independent configurations](#independent-configurations),
plus two HashiCorp Education snapshots ([dependencies](https://github.com/hashicorp-education/learn-terraform-dependencies/tree/436091a824458d9a280e1c3aa9bb23fc53a78874)
and [expressions](https://github.com/hashicorp-education/learn-terraform-expressions/tree/824d07a1bb99d31f2b3a4408709609619bf47ac6))
and [shared + nested](../fixtures/terraform/expressions/shared). The latter
has two roots, three calls to one child and an independent configuration
combining resource and dynamic block iteration.

**Coverage.** A separate offline source scan recorded the actual Trivy
configuration calls and exclusions. Of 15 inputs, fully native went from
8 to 11, partial stayed at 1 and full fallback went from 6 to 3. Counting
connected local modules together, native coverage rose from 19 to 24 of
44 configurations and from 52 to 67 of 262 Terraform files (20% → 26%).
These are selected development cases, not an estimate of population coverage.

| Input | Native configurations | Native files | First blocking checks on remaining files |
| --- | ---: | ---: | --- |
| Eight already-native controls | 18/18 | 48/48 | None |
| Dynamic credentials | 1 → 2 of 12 | 4 → 8 of 48 | Provider 20, data 12, resource 4, expression 4 |
| Dependencies | 0 → 1 of 1 | 0 → 4 of 4 | None |
| Expressions | 0 → 1 of 1 | 0 → 3 of 3 | None |
| Shared + nested | 0 → 2 of 2 | 0 → 4 of 4 | None |
| Public AWS | 0/4 | 0/105 | File functions prevent a safe split |
| Public Azure | 0/1 | 0/30 | Unsupported expressions in the shared configuration |
| Public GCP | 0/5 | 0/20 | Expression 13, resource 4, module source 3 |

**Measurement.** All **540 jobs** completed without partial scopes or
cgroup OOMs and matched both report digests across repeats, images and
modes. Nine cold bundle jobs and nine warm jobs per image per input,
baseline first, on shared Linux arm64 Docker with 3 CPUs, 3 GiB, networking
disabled, identical read-only snapshots per pair and single-commit bundles
(no full history). p95 is the slowest of nine. CPU sums job cgroup CPU;
peak is cgroup memory including cache, not process RSS. Idle RSS shows
sampled worker/helper maxima between jobs. Startup was measured once per
worker, separately from job latency: median/p95 across 15 workers per image
was 395/612 → 406/581 ms.

**Trade-offs.** The two tutorials and shared fixture avoided cold Trivy
startup. Warm dependencies still regressed 98 → 124 ms despite less IaC
time. The small control's cold median was unchanged but p95 rose 115 → 132 ms.
Full fallback still uses Trivy. Its object merge now avoids sorting keys and
copying a temporary map. Azure improved in both modes; AWS cold and GCP in
both modes regressed. Neither the shared host nor these sample sizes support
a general speedup or a capacity estimate.

### Cold jobs after #56

| Input | Wall ms median/p95 | IaC ms median/p95 | CPU ms median/p95 | Peak MiB |
| --- | ---: | ---: | ---: | ---: |
| small | 108/115 → 108/132 | 19/22 → 20/26 | 319/346 → 339/357 | 111 → 103 |
| large | 159/170 → 151/174 | 42/52 → 42/44 | 418/439 → 418/440 | 129 → 135 |
| mixed | 155/185 → 152/176 | 46/47 → 44/51 | 443/472 → 441/463 | 129 → 131 |
| all | 159/178 → 147/170 | 46/71 → 46/51 | 452/476 → 449/464 | 130 → 131 |
| API Gateway | 122/156 → 133/154 | 23/27 → 24/29 | 378/496 → 402/418 | 116 → 107 |
| iteration | 132/146 → 121/152 | 24/29 → 23/26 | 394/410 → 371/385 | 101 → 105 |
| split | 171/191 → 190/217 | 48/51 → 54/64 | 449/458 → 508/525 | 132 → 138 |
| provider versioning | 121/136 → 119/147 | 20/26 → 22/24 | 365/385 → 354/363 | 104 → 105 |
| dynamic credentials | 543/611 → 544/674 | 526/563 → 523/656 | 1012/1100 → 1026/1224 | 141 → 144 |
| publicazure | 1170/1238 → 885/1063 | 1130/1218 → 868/1049 | 2514/2705 → 1944/2264 | 421 → 215 |
| publicgcp | 693/801 → 826/959 | 676/785 → 794/911 | 1382/1543 → 1711/1848 | 256 → 326 |
| publicaws | 1614/2136 → 1796/2256 | 1585/2107 → 1759/2221 | 3776/4980 → 4126/5169 | 304 → 291 |
| dependencies | 725/824 → 112/157 | 712/802 → 23/31 | 1267/1475 → 340/439 | 142 → 130 |
| expressions | 754/893 → 211/320 | 740/876 → 38/55 | 1366/1541 → 606/828 | 233 → 133 |
| shared + nested | 728/784 → 184/225 | 714/770 → 32/70 | 1286/1384 → 517/658 | 151 → 100 |

### Warm jobs after #56

| Input | Wall ms median/p95 | IaC ms median/p95 | CPU ms median/p95 | Peak MiB | Startup ms | Idle RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| small | 110/115 → 111/126 | 19/26 → 22/28 | 330/365 → 318/359 | 202 → 199 | 341 → 314 | 5/161 → 5/166 |
| large | 158/167 → 169/182 | 40/55 → 43/47 | 401/412 → 430/461 | 219 → 250 | 356 → 387 | 5/164 → 5/198 |
| mixed | 154/172 → 142/166 | 43/51 → 41/45 | 426/455 → 411/445 | 260 → 223 | 356 → 376 | 5/201 → 5/169 |
| all | 161/171 → 150/178 | 49/54 → 45/56 | 445/485 → 409/470 | 223 → 250 | 367 → 360 | 5/167 → 5/200 |
| API Gateway | 134/154 → 143/158 | 23/27 → 24/27 | 402/423 → 410/427 | 270 → 227 | 423 → 469 | 5/197 → 5/182 |
| iteration | 110/134 → 114/128 | 22/25 → 21/29 | 346/371 → 332/378 | 197 → 228 | 425 → 406 | 5/168 → 5/200 |
| split | 192/202 → 180/197 | 50/82 → 44/52 | 489/522 → 446/466 | 237 → 257 | 446 → 392 | 5/171 → 5/200 |
| provider versioning | 117/134 → 119/130 | 21/29 → 21/23 | 360/391 → 349/358 | 200 → 214 | 394 → 358 | 5/175 → 5/188 |
| dynamic credentials | 197/224 → 187/219 | 137/165 → 123/141 | 582/656 → 543/638 | 248 → 241 | 411 → 426 | 5/223 → 5/210 |
| publicazure | 696/789 → 660/702 | 679/768 → 642/678 | 1847/2047 → 1677/1823 | 304 → 309 | 327 → 450 | 5/270 → 5/268 |
| publicgcp | 340/414 → 405/436 | 291/329 → 355/386 | 958/1014 → 1118/1242 | 429 → 383 | 395 → 493 | 5/242 → 5/234 |
| publicaws | 1858/2406 → 1487/2398 | 1821/2372 → 1457/2312 | 4881/5683 → 3863/6152 | 629 → 403 | 568 → 581 | 5/270 → 5/270 |
| dependencies | 98/104 → 124/143 | 27/37 → 24/29 | 308/320 → 371/392 | 218 → 193 | 342 → 294 | 5/191 → 5/166 |
| expressions | 181/193 → 156/166 | 50/79 → 26/29 | 496/566 → 422/468 | 233 → 216 | 515 → 503 | 5/209 → 5/164 |
| shared + nested | 182/206 → 155/161 | 84/112 → 28/34 | 521/631 → 431/457 | 217 → 228 | 612 → 422 | 5/196 → 5/185 |

## Isolated registry calls

Compared merged `0455b88` (#65) to the candidate with the same limits,
snapshots and single-commit bundles (no full history) as [the previous
run](#shared-modules-and-root-outputs). Used nine inputs: the small, large,
mixed-provider and mixed IaC controls, four public snapshots and a new
[registry fixture](../fixtures/terraform-registry). Its two local buckets
give opposite versioning verdicts alongside a registry module call.

**What ran.** Separate offline CLI probes recorded configuration calls,
skip paths and manifest reviews and matched automatic and forced fallback
JSON and SARIF bytes. Across these nine inputs, fully native went from 4
to 5, partial from 1 to 2 and full fallback from 4 to 2. Native coverage
rose from 6 to 9 of 27 connected configurations and 39 to 48 of 236
Terraform files.

- GCP went from 0/20 to 7/20 files: two example configurations contain
  isolated registry calls. This covers the declarations, not the contents
  of remote modules. The other three configurations (13 files) still have
  unsupported expressions. The registry fixture went from 0/2 to 2/2.
- AWS and Azure still require Trivy for all 105 and 30 Terraform files.
  Dynamic credentials stayed at 8/48. On AWS, Azure and GCP, the decoder
  accounted for the other manifests and avoided a second review process.
  Trivy still checked the non-native inputs.

**Timing.** All **324 jobs** completed with matching JSON and SARIF digests
and no cgroup OOMs. Nine cold and nine warm jobs per input per image, baseline
first, on shared Linux arm64 Docker with 3 CPUs, 3 GiB and networking disabled.
p95 is the slowest sample. CPU is summed job cgroup CPU. Peak is cgroup
memory including cache; idle RSS gives worker/helper maxima between jobs.
Startup median/p95 across nine separate workers per image was 501/550 →
462/774 ms, excluded from warm job latency.

GCP cold wall median fell 757 → 640 ms. Warm IaC fell 344 → 256 ms,
but warm wall median moved only 417 → 406 ms and p95 rose 920 → 989 ms.
The mixed-provider control regressed in both modes. Small warm wall median
was unchanged while CPU rose 380 → 386 ms. These selected cases and shared
host timings do not establish a general speedup or a memory reduction.

### Cold jobs after #65

| Input | Wall ms median/p95 | IaC ms median/p95 | CPU ms median/p95 | Peak MiB |
| --- | ---: | ---: | ---: | ---: |
| small | 167/192 → 141/171 | 27/29 → 22/30 | 468/521 → 395/457 | 107 → 99 |
| large | 177/228 → 168/191 | 52/83 → 40/52 | 476/618 → 420/509 | 130 → 133 |
| mixed | 194/233 → 223/275 | 53/92 → 67/78 | 508/636 → 641/741 | 125 → 127 |
| all | 201/227 → 223/270 | 69/80 → 79/116 | 596/621 → 641/720 | 130 → 130 |
| registry | 666/756 → 182/204 | 651/744 → 37/66 | 1165/1302 → 496/595 | 163 → 110 |
| dynamic credentials | 595/713 → 546/610 | 572/685 → 532/595 | 1105/1308 → 1008/1087 | 143 → 150 |
| publicgcp | 757/958 → 640/731 | 740/930 → 619/712 | 1497/1867 → 1292/1494 | 264 → 255 |
| publicazure | 1040/1288 → 718/894 | 1016/1264 → 706/881 | 2220/2716 → 1647/1948 | 204 → 211 |
| publicaws | 1929/2229 → 1653/2152 | 1893/2200 → 1618/2120 | 4468/5163 → 3914/5194 | 313 → 310 |

### Warm jobs after #65

| Input | Wall ms median/p95 | IaC ms median/p95 | CPU ms median/p95 | Peak MiB | Startup ms | Idle RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| small | 134/150 → 134/148 | 23/28 → 22/25 | 380/404 → 386/406 | 213 → 232 | 408 → 388 | 4/178 → 4/200 |
| large | 196/227 → 187/211 | 51/54 → 49/78 | 504/536 → 505/532 | 209 → 229 | 469 → 454 | 4/156 → 4/170 |
| mixed | 184/213 → 207/244 | 53/103 → 60/76 | 501/619 → 575/670 | 227 → 216 | 482 → 454 | 4/172 → 4/167 |
| all | 200/219 → 202/229 | 63/95 → 65/99 | 539/575 → 575/614 | 219 → 249 | 501 → 480 | 4/164 → 4/200 |
| registry | 176/187 → 159/179 | 50/85 → 30/42 | 479/535 → 456/483 | 216 → 199 | 550 → 551 | 4/190 → 4/161 |
| dynamic credentials | 189/206 → 197/217 | 120/138 → 127/146 | 528/584 → 546/635 | 269 → 252 | 420 → 439 | 4/231 → 4/229 |
| publicgcp | 417/920 → 406/989 | 344/719 → 256/718 | 1122/2308 → 1030/2285 | 906 → 384 | 510 → 774 | 4/243 → 4/240 |
| publicazure | 996/2161 → 933/1134 | 953/1974 → 908/1072 | 2497/5393 → 2465/2944 | 299 → 394 | 504 → 556 | 4/269 → 4/268 |
| publicaws | 1572/1637 → 1534/1563 | 1538/1604 → 1494/1533 | 4081/4346 → 4062/4105 | 541 → 414 | 503 → 462 | 4/271 → 4/270 |

## Iteration references

Compared `2c4ae58` (#69) to the [ordering patch](../trivy/references.patch)
on the same revision. The pinned parser asks whether each `count` and
`for_each` expression references each block. It now walks the expression
once per attribute, then matches those references in the original block
order. Matching can still take quadratic time. Nothing is retained between
expressions, modules or jobs. In separate CPU profiles of 15 warm Terraform
helper requests per image on the AWS snapshot, block ordering accounted for
5.26 of 34.63 sampled CPU seconds before and 0.75 of 27.58 after.
The timings below use uninstrumented images.

**Inputs.** Reused the [registry run](#isolated-registry-calls) inputs
except the registry fixture. Added the [iteration control](../fixtures/terraform/expressions/iteration)
and one synthetic file with 250 EFS declarations. Half use
`count = var.enabled && var.size > 0 ? var.size : 0` with defaults true
and 1, and encrypt nonzero indices. The others use
`for_each = var.enabled ? var.items : {}` and encrypt according to
`each.value`, with defaults `{ first = false, second = true }`.
That gives 375 instances and 250 AWS-0037 findings.

**Coverage did not change.** Separate offline CLI checks recorded actual
Trivy calls and skip paths and matched both reports byte for byte against
forced fallback. Six inputs ran fully natively, two partially (GCP and
dynamic credentials), two entirely through fallback (AWS and Azure).
Native: 10/28 connected configurations, 49/237 Terraform files. AWS file
access and Azure's shared module still prevent a safe split.

**Measurement.** All **360 jobs** matched JSON and SARIF digests across
repeats, modes and images with no incomplete scopes or cgroup OOMs.
Same single-commit bundles, offline snapshots and limits per pair: Linux
arm64 Docker, 3 CPUs, 3 GiB, no network. Nine cold and nine warm jobs per
input per image, baseline first. p95 is the slowest sample. CPU is summed
job cgroup CPU. Peak is cgroup memory including cache. Idle RSS gives
worker/helper maxima between jobs. Startup median/p95 for ten workers per
image was 311/343 → 305/328 ms, separate from warm job latency.

**Trade-offs.** AWS cold/warm median wall fell 30%/24% and CPU fell 33%/24%.
Peak rose 24/12 MiB. On the synthetic references input, median IaC time
more than halved but wall fell only 9%/7%. Small cold median rose 1 ms,
the small iteration control rose 12 ms cold and the large control rose
24 ms warm. Azure warm p95 rose 526 → 612 ms. These are selected inputs
on a shared host, not evidence of a general speedup.

### Cold jobs after #69

| Input | Wall ms median/p95 | IaC ms median/p95 | CPU ms median/p95 | Peak MiB |
| --- | ---: | ---: | ---: | ---: |
| small | 94/104 → 95/110 | 22/36 → 18/22 | 289/301 → 283/308 | 116 → 107 |
| large | 131/144 → 128/147 | 36/41 → 38/45 | 361/390 → 362/408 | 142 → 130 |
| mixed | 117/144 → 114/133 | 37/46 → 39/44 | 362/384 → 357/364 | 153 → 140 |
| all | 120/141 → 128/146 | 42/46 → 42/48 | 359/381 → 386/405 | 146 → 131 |
| iteration | 92/104 → 104/125 | 22/32 → 21/24 | 289/301 → 301/346 | 115 → 105 |
| references | 166/173 → 151/171 | 152/165 → 68/100 | 486/498 → 402/421 | 150 → 132 |
| dynamic credentials | 396/444 → 391/430 | 383/434 → 375/407 | 758/793 → 764/790 | 133 → 143 |
| publicgcp | 511/618 → 496/531 | 481/605 → 484/516 | 1111/1394 → 1045/1081 | 398 → 262 |
| publicazure | 721/838 → 715/768 | 706/823 → 699/755 | 1601/1815 → 1620/1666 | 213 → 207 |
| publicaws | 1715/2534 → 1193/1320 | 1693/2413 → 1171/1298 | 4178/5526 → 2810/3022 | 305 → 329 |

### Warm jobs after #69

| Input | Wall ms median/p95 | IaC ms median/p95 | CPU ms median/p95 | Peak MiB | Startup ms | Idle RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| small | 95/114 → 92/100 | 18/21 → 21/24 | 288/308 → 284/302 | 200 → 226 | 326 → 305 | 4/164 → 4/201 |
| large | 129/157 → 153/167 | 38/46 → 43/57 | 366/376 → 400/435 | 234 → 276 | 314 → 291 | 4/178 → 4/162 |
| mixed | 124/164 → 118/156 | 42/43 → 36/54 | 359/461 → 355/414 | 223 → 239 | 327 → 319 | 5/168 → 4/166 |
| all | 121/152 → 114/144 | 41/43 → 39/46 | 364/400 → 355/382 | 247 → 224 | 343 → 279 | 5/193 → 5/171 |
| iteration | 95/99 → 94/98 | 20/27 → 17/20 | 283/294 → 284/294 | 213 → 224 | 324 → 306 | 4/185 → 4/190 |
| references | 176/186 → 164/184 | 157/171 → 70/103 | 495/514 → 405/440 | 239 → 249 | 307 → 278 | 4/168 → 4/186 |
| dynamic credentials | 128/152 → 146/178 | 78/107 → 81/126 | 398/438 → 426/472 | 263 → 258 | 302 → 325 | 4/234 → 4/218 |
| publicgcp | 286/319 → 292/309 | 154/208 → 149/166 | 649/718 → 668/686 | 363 → 355 | 288 → 269 | 5/249 → 4/234 |
| publicazure | 492/526 → 468/612 | 479/502 → 450/599 | 1313/1437 → 1277/1566 | 301 → 315 | 282 → 305 | 5/268 → 4/269 |
| publicaws | 1064/1514 → 812/945 | 1040/1475 → 787/921 | 2829/3937 → 2140/2455 | 388 → 400 | 295 → 328 | 5/270 → 4/270 |
