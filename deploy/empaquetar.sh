#!/bin/sh
# Genera el paquete que se entrega al cliente (proveedor; desde la raíz del repositorio):
#
#   sh deploy/empaquetar.sh [versión] [--sin-construir]
#
# Construye la consola web (npm), y deja en dist/mdr-<versión>.tar.gz un directorio mdr-<versión>/ con
# el programa DEL ÚLTIMO COMMIT (git archive: nada sin versionar) sin tests ni perfiles del laboratorio, la herramienta mdr, las plantillas de deploy/,
# la consola construida, instalar.sh y VERSION. El cliente: tar -xzf … && cd mdr-… && sudo ./instalar.sh
set -eu
RAIZ=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$RAIZ"
DESCRITO=$(git describe --tags --always --dirty 2>/dev/null | sed 's/^v//')
VERSION="${1:-$DESCRITO}"
case "$VERSION" in --*|"") VERSION=$DESCRITO ;; esac
if [ -n "$(git status --porcelain -- backend/mdr bin deploy)" ]; then
  echo "empaquetar: aviso: hay cambios sin commit en backend/mdr/, bin/ o deploy/; el paquete se hace desde el último commit y NO los lleva" >&2
fi
if [ "${1:-}" != "--sin-construir" ] && [ "${2:-}" != "--sin-construir" ]; then
  (cd frontend && npm ci --silent && npm run build --silent)
fi
[ -f frontend/dist/index.html ] || { echo "empaquetar: falta frontend/dist (construye la consola)" >&2; exit 1; }

NOMBRE="mdr-$VERSION"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
D="$TMP/$NOMBRE"
mkdir -p "$D/frontend"
# Solo lo versionado, del último commit: nada local (datos ignorados, ficheros sueltos) se cuela.
git archive --format=tar HEAD backend/mdr bin deploy | tar -x -C "$D"
rm -f "$D/deploy/empaquetar.sh"
cp -a frontend/dist "$D/frontend/"
cp "$D/deploy/instalar.sh" "$D/instalar.sh"
echo "$VERSION" > "$D/VERSION"
rm -rf "$D/backend/mdr/perfiles"
find "$D" -name __pycache__ -type d -prune -exec rm -rf {} +
mkdir -p dist
tar -czf "dist/$NOMBRE.tar.gz" -C "$TMP" "$NOMBRE"
echo "dist/$NOMBRE.tar.gz ($(du -h "dist/$NOMBRE.tar.gz" | cut -f1))"
