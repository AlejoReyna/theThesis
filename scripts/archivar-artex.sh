#!/usr/bin/env bash
# archivar-artex.sh — Archiva ARTEX en frío para reproducibilidad de la tesis Daredevil.
#
# GUARDAR ≠ INSTALAR: esto solo COPIA archivos (código, releases, imágenes).
# No ejecuta ARTEX, no levanta contenedores, no toca tu Docker en modo "run".
#
# Uso:
#   bash archivar-artex.sh /Volumes/MiSSD/artex-archive            # fuente + releases (chico, ~100 MB)
#   bash archivar-artex.sh /Volumes/MiSSD/artex-archive con-imagenes  # + imágenes OCI (~varios GB, SOLO SSD)
#
# Requisitos: git, gh (autenticado: `gh auth status`), shasum. Para imágenes: skopeo (`brew install skopeo`).
set -euo pipefail

DEST="${1:?Da la ruta destino en el SSD, p.ej. /Volumes/MiSSD/artex-archive}"
WITH_IMAGES="${2:-no}"

# Versión fijada que vas a citar en la tesis. Añade más si quieres (v0.7.1, etc.).
VERSIONS=(v0.7.2)
# Repos a espejar: ARTEX + su motor Norma (ARTEX fija github.com/BaaRai/Norma) + el upstream del motor.
REPOS=(https://github.com/BaaRai/ARTEX https://github.com/BaaRai/Norma https://github.com/Autumn-27/norma)
IMAGES=(artex artex-runner artex-worker artex-egress-proxy)

say(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){  printf '\033[32m[+]\033[0m %s\n' "$*"; }
die(){ printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

command -v git >/dev/null || die "falta git"
command -v gh  >/dev/null || die "falta gh (GitHub CLI)"
gh auth status >/dev/null 2>&1 || die "gh no está autenticado: corre 'gh auth login'"

mkdir -p "$DEST"/{source,releases,images,provenance}
case "$(df -P "$DEST" | awk 'NR==2{print $1}')" in
  /dev/disk1*|/dev/disk3*) printf '\033[33m[!]\033[0m OJO: %s parece el disco interno. Apunta al SSD externo.\n' "$DEST";;
esac

# ── 1) Código + historia completa (espejo bare: todas las ramas, tags y refs) ──
for r in "${REPOS[@]}"; do
  name="$(basename "$r")"
  say "Espejando $r ..."
  if [ -d "$DEST/source/$name.git" ]; then
    git -C "$DEST/source/$name.git" remote update --prune || true
  else
    # --mirror: copia el repo como datos. Nunca lo ejecuta.
    git clone --mirror "$r" "$DEST/source/$name.git" || printf '\033[33m[!]\033[0m %s no disponible (¿ya lo tumbaron?)\n' "$r"
  fi
done
ok "Código espejado en $DEST/source/"

# ── 2) Artefactos de release firmados (zips + SHA256SUMS + SBOM) ──
for v in "${VERSIONS[@]}"; do
  say "Bajando release $v (binarios + checksums + SBOM) ..."
  mkdir -p "$DEST/releases/$v"
  gh release download "$v" -R BaaRai/ARTEX -D "$DEST/releases/$v" --clobber \
    || printf '\033[33m[!]\033[0m release %s no disponible\n' "$v"
  # Guarda el bundle de attestation para poder verificar la procedencia OFFLINE después.
  z="$(ls "$DEST/releases/$v"/*linux-amd64.zip 2>/dev/null | head -1 || true)"
  [ -n "$z" ] && gh attestation download "$z" -R BaaRai/ARTEX -p "$DEST/releases/$v" 2>/dev/null || true
done
ok "Releases en $DEST/releases/"

# ── 3) Imágenes de contenedor → archivo OCI (SIN daemon de Docker, no se instalan ni corren) ──
if [ "$WITH_IMAGES" = "con-imagenes" ]; then
  command -v skopeo >/dev/null || die "para imágenes instala skopeo: brew install skopeo"
  for v in "${VERSIONS[@]}"; do
    for img in "${IMAGES[@]}"; do
      say "Copiando ghcr.io/baarai/$img:$v (amd64+arm64) a archivo OCI ..."
      # --all: trae el índice multi-arch (arm64 para tu M2, amd64 para el nodo EC2).
      skopeo copy --all "docker://ghcr.io/baarai/$img:$v" \
        "oci-archive:$DEST/images/${img}-${v}.oci.tar:ghcr.io/baarai/${img}:${v}" \
        || printf '\033[33m[!]\033[0m no se pudo copiar %s:%s\n' "$img" "$v"
    done
  done
  ok "Imágenes OCI en $DEST/images/ (restaurar con: skopeo copy oci-archive:... docker-daemon:...)"
else
  say "Imágenes omitidas (pasa 'con-imagenes' como 2º argumento para incluirlas). El código basta para reconstruir."
fi

# ── 4) Manifiesto de procedencia (para citar y verificar en la tesis) ──
MAN="$DEST/provenance/MANIFEST.md"
{
  echo "# Archivo ARTEX — procedencia (Daredevil, Objetivo 5)"
  echo
  echo "Fecha de archivado: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "Licencia ARTEX: AGPL-3.0 (conservar y redistribuir el código fuente está permitido)."
  echo
  echo "## Versiones fijadas"
  for v in "${VERSIONS[@]}"; do echo "- ARTEX \`$v\`"; done
  echo
  echo "## Procedencia verificada (al momento de la auditoría)"
  echo "- \`v0.7.2\` = commit \`1418228fc374b9df6bcb2fa1dded695571bf7ceb\`"
  echo "- Build firmado por \`.github/workflows/release.yml\` en runner github-hosted (Sigstore)."
  echo "- Motor: \`github.com/BaaRai/Norma\` v0.4.14 \`h1:MzJpsiBmbIofBSamk8YM5bZW9RPfXSvX6tyV4QK6iRc=\`,"
  echo "  v0.4.15 \`h1:x6cePxQ40Um0Cau8jGK9wDhXi02Zta3CC9bQsrBU2Z4=\` (coinciden con sum.golang.org)."
  echo
  echo "## Cómo verificar lo archivado"
  echo '```bash'
  echo "# Checksums de los releases (el propio zip trae SHA256SUMS):"
  echo "cd releases/<version> && shasum -a 256 -c SHA256SUMS"
  echo "# Procedencia firmada (online, mientras GitHub exista):"
  echo "gh attestation verify releases/<version>/artex-<v>-linux-amd64.zip -R BaaRai/ARTEX"
  echo '```'
  echo
  echo "## Cómo restaurar para el laboratorio (en la VM Linux del SSD)"
  echo '```bash'
  echo "# Código:   git clone source/ARTEX.git ARTEX && cd ARTEX && git checkout <version>"
  echo "# Imágenes: skopeo copy oci-archive:images/artex-<v>.oci.tar docker-daemon:ghcr.io/baarai/artex:<v>"
  echo '```'
  echo
  echo "## Inventario de imágenes (digests)"
  for v in "${VERSIONS[@]}"; do for img in "${IMAGES[@]}"; do
    f="$DEST/images/${img}-${v}.oci.tar"
    [ -f "$f" ] && echo "- ${img}:${v} → sha256:$(shasum -a 256 "$f" | awk '{print $1}') (tar OCI)"
  done; done
} > "$MAN"

# Checksums globales del archivo (integridad del propio respaldo)
( cd "$DEST" && find source releases images -type f 2>/dev/null -print0 | xargs -0 shasum -a 256 > provenance/CHECKSUMS.sha256 2>/dev/null ) || true

ok "Manifiesto: $MAN"
ok "Listo. Archivo en frío en: $DEST"
echo "   Tamaño:"; du -sh "$DEST"/* 2>/dev/null || true
