#!/bin/sh
set -eu
for last do :; done
if [ -f "${0%/*}/cached-only" ]; then
    case "${0##*/}:$1" in
        trivy:fs|trivy:sbom|paikata-trivy:config)
            test "$TRIVY_SKIP_DB_UPDATE:$TRIVY_SKIP_JAVA_DB_UPDATE:$TRIVY_SKIP_CHECK_UPDATE" = true:true:true ;;
        osv-scanner:scan)
            case " $* " in *" --download-offline-databases "*) exit 2 ;; esac ;;
    esac
fi
case "${0##*/}:$1" in
    git:*)
        case " $* " in
            *" init "*) /bin/mkdir .git ;;
            *" checkout "*)
                /bin/mkdir -p .github/workflows
                /bin/cp '@WORKFLOW@' .github/workflows/
                echo 'FROM scratch' > Dockerfile; printf '\n%s\n' AKIAQ3EGRIP5TBCWH7KD > example.env ;;
            *" rev-parse "*) echo @REVISION@ ;;
            *" log "*)
                echo 'commit @REVISION@'
                printf 'diff --git a/example.env b/example.env\n--- /dev/null\n+++ b/example.env\n'
                printf '@@ -0,0 +1,2 @@\n+\n+%s\n' AKIAQ3EGRIP5TBCWH7KD ;;
        esac
        exit 0 ;;
    trivy:fs)
        case " $* " in
            *" cyclonedx "*)
                test -f "${0%/*}/fail-convert"
                result=repo.cdx ;;
            *) result=deps ;;
        esac ;;
    trivy:convert)
        test ! -f "${0%/*}/fail-convert"
        /usr/bin/grep -q 'pkg:npm/lodash@4.17.10' "$last"
        if /usr/bin/grep -q 'Vulnerabilities' "$last"; then exit 2; fi
        result=repo.cdx ;;
    paikata-trivy:manifests) echo '{"Checks":[],"Private":{},"Issues":[],"Incomplete":false}'; exit 0 ;;
    paikata-decode:*)
        echo '{"files":[null,null,[{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"demo"}}],null],"inert":[false,false,false,false],"ansible":false,"terraform":null,"reviewed_manifests":0,"rules":{},"private":{}}'
        exit 0 ;;
    paikata-trivy:config)
        if [ -f "$last/native.yaml" ]; then
            case " $* " in *" --skip-files $last/native.yaml "*) ;; *) exit 2 ;; esac
            case " $* " in *" --skip-files $last/other.yaml "*) exit 2 ;; esac
        fi
        result=iac ;;
    trivy:k8s) result=cluster ;;
    trivy:image) result=image.cdx ;;
    trivy:sbom)
        if /usr/bin/grep -q 'pkg:npm/lodash@4.17.12' "$last"; then
            if [ -f "${0%/*}/fail-upgrade" ]; then exit 2; fi
            echo '{"SchemaVersion":2,"Results":[{"Target":"Node.js","Type":"node-pkg",
                "Packages":[{"Name":"lodash","Version":"4.17.10"},{"Name":"lodash","Version":"4.17.12"},{"Name":"lodash","Version":"4.17.21"}],
                "Vulnerabilities":[{"PkgName":"lodash","InstalledVersion":"4.17.10","VulnerabilityID":"CVE-2019-10744"}]}]}'
            exit 0
        elif /usr/bin/grep -q 'python3.7' "$last"; then
            result=recheck
        else
            /usr/bin/grep -q 'pkg:npm/lodash@4.17.10' "$last"
            result=deps
        fi
        /usr/bin/sed '1,2d;3s/^.*"Results": //;$d;s|/data/repo/||g' "$FIXTURES/$result.json"
        exit 0 ;;
    opengrep:scan)
        case " $* " in
            *" --project-root "*" --force-exclude "*) test -f "$last" ;;
            *" --project-root "*|*" --force-exclude "*) exit 2 ;;
            *)
                if [ -f "$last/large.py" ]; then
                    test "$5" = 2
                    test "$OCAMLRUNPARAM" = "s=4000000"
                elif [ ! -f "$last/package.json" ] && [ ! -d "$last/reports" ]; then
                    test "$5" = 1
                    test -z "${OCAMLRUNPARAM+x}"
                fi ;;
        esac
        result=sast ;;
    osv-scanner:scan)
        case " $* " in
            *" --recursive "*) case " $* " in *" --x-plugins julia/manifesttoml,ocaml/opam,erlang/rebarlock,dotnet/paketlock,dotnet/projectassetsjson,go/vendormodules,php/composerinstalled,javascript/yarnpnp "*) ;; *) exit 2 ;; esac ;;
        esac
        if [ -f "${0%/*}/partial-osv" ]; then echo SENTINEL >&2; fi
        case "$last" in
            osv-scanner:*)
                if /usr/bin/grep -q '4.17.12' "${last#osv-scanner:}"; then
                    echo '{"results":[{"source":{},"packages":[
                        {"package":{"name":"lodash","version":"4.17.10","ecosystem":"npm"},
                         "vulnerabilities":[{"id":"GHSA-29mw-wpgm-hmr9"},{"id":"GHSA-35jh-r3h4-6jhm"}]},
                        {"package":{"name":"lodash","version":"4.17.12","ecosystem":"npm"},
                         "vulnerabilities":[{"id":"GHSA-29mw-wpgm-hmr9"},{"id":"GHSA-35jh-r3h4-6jhm"}]},
                        {"package":{"name":"lodash","version":"4.17.21","ecosystem":"npm"}}]}]}'
                    exit 0
                fi ;;
        esac
        result=malware ;;
    zap.sh:*) /bin/cat "$FIXTURES/web.json" > report.json; exit 0 ;;
    curl:*)
        case "$last" in
            */products/python/) result=eol ;;
            */products/debian/) echo '{"result":{"releases":[{"name":"10","eolFrom":"2024-06-30"}]}}'; exit 0 ;;
            *known_exploited_vulnerabilities.json) result=kev ;;
            *epss*) result=epss ;;
            *) exit 2 ;;
        esac ;;
    *) exit 2 ;;
esac
/usr/bin/sed 's|/data/repo/||g' "$FIXTURES/$result.json"
if [ "$result" = malware ]; then exit 1; fi
