#!/usr/bin/env bash
# Check the first-call code of the actual Release implementation on .NET 8 x64.
set -euo pipefail
if [[ $# != 2 ]]; then
    printf 'Usage: %s MLKem.Validation.dll assembly-output\n' "$0" >&2
    exit 2
fi

: > "$2"
DOTNET_TieredCompilation=1 DOTNET_TieredPGO=0 DOTNET_TC_QuickJit=1 DOTNET_TC_QuickJitForLoops=1 \
    DOTNET_JitDisasm='MLKEM.NetCore.Polynomial:Reduce MLKEM.NetCore.Polynomial:DivideByQ MLKEM.NetCore.Polynomial:EstimateQuotient MLKEM.NetCore.MLKem:Compress' \
    DOTNET_JitDisasmAssemblies=ML-KEM.NetCore DOTNET_JitStdOutFile="$2" dotnet "$1" cold

for method in 'Polynomial:Reduce' 'Polynomial:DivideByQ' 'Polynomial:EstimateQuotient' 'MLKem:Compress'; do
    grep -Eq "^; Assembly listing for method MLKEM\.NetCore\.$method\\(.*\\(Tier0\\)" "$2" || {
        printf 'Missing Tier 0 assembly for %s\n' "$method" >&2
        exit 1
    }
done

if grep -En '^[[:space:]]+(idiv|div)[[:space:]]' "$2"; then
    printf 'Integer divide in secret arithmetic at Tier 0.\n' >&2
    exit 1
fi

printf 'Tier 0 reduction and compression contain no integer divide.\n'
