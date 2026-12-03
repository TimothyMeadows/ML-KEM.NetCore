#!/usr/bin/env bash
# Run from any directory with the .NET 8 SDK active.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
mkdir -p "${1:?usage: collect_linux_evidence.sh ARTIFACT_DIRECTORY [CPU_LIST]}"
evidence=$(cd "$1" && pwd)
read -r -a cpus <<< "${2:-$(taskset -pc $$ | awk '{print $NF}')}"
cd "$repo"

dotnet --info > "$evidence/dotnet-info.txt"
{ uname -a; lscpu; } > "$evidence/platform.txt"
dotnet build tools/MLKem.Validation -c Release -m:1 -p:UseSharedCompilation=false
harness=tools/MLKem.Validation/bin/Release/net8.0/MLKem.Validation.dll

# Clear the listings so the JIT cannot append sections from earlier runs.
for listing in fullopts default-tiers scalar-fullopts fixed-time-equals; do
    : > "$evidence/$listing.asm"
done
unset DOTNET_TieredCompilation DOTNET_TieredPGO DOTNET_EnableHWIntrinsic DOTNET_ReadyToRun DOTNET_JitStdOutFile

export DOTNET_JitDisasm='*'
export DOTNET_JitDisasmAssemblies=ML-KEM.NetCore
env DOTNET_TieredCompilation=0 DOTNET_JitStdOutFile="$evidence/fullopts.asm" \
    taskset -c "${cpus[0]}" dotnet "$harness" timing "$evidence/disasm-fullopts.csv" 1 > "$evidence/disasm-fullopts.log"
env DOTNET_JitStdOutFile="$evidence/default-tiers.asm" \
    taskset -c "${cpus[0]}" dotnet "$harness" timing "$evidence/disasm-default.csv" 1 > "$evidence/disasm-default.log"
env DOTNET_EnableHWIntrinsic=0 DOTNET_TieredCompilation=0 DOTNET_JitStdOutFile="$evidence/scalar-fullopts.asm" \
    taskset -c "${cpus[0]}" dotnet "$harness" timing "$evidence/disasm-scalar.csv" 1 > "$evidence/disasm-scalar.log"
env DOTNET_ReadyToRun=0 DOTNET_TieredCompilation=0 \
    DOTNET_JitDisasm='System.Security.Cryptography.CryptographicOperations:FixedTimeEquals' \
    DOTNET_JitDisasmAssemblies=System.Security.Cryptography DOTNET_JitStdOutFile="$evidence/fixed-time-equals.asm" \
    taskset -c "${cpus[0]}" dotnet "$harness" timing "$evidence/disasm-fte.csv" 1 > "$evidence/disasm-fte.log"
unset DOTNET_JitDisasm DOTNET_JitDisasmAssemblies

samples=()
for i in 0 1 2; do
    csv="$evidence/timing-default-$((i + 1)).csv"
    taskset -c "${cpus[i % ${#cpus[@]}]}" dotnet "$harness" timing "$csv" 4000 > "${csv%.csv}.log"
    samples+=("$csv")
done
python3 tools/summarize_timing.py "${samples[@]}" > "$evidence/timing-summary.log"
