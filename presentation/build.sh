#!/usr/bin/env bash
# Gera presentation/apresentacao.pdf a partir de presentation/slides.html.
#
#   presentation/build.sh                 # Chromium/Chrome local, se existir; senão Docker
#   USE_DOCKER=1 presentation/build.sh    # força o Docker (Alpine + Chromium + Noto Sans)
#   presentation/build.sh --png 7         # só o diapositivo 7, em PNG (para rever)
#
# Não abre portas nem inicia serviços: o Chromium corre em modo headless e sai.
# Com o Docker, o resultado é sempre igual (mesmas fontes); com um Chrome local,
# usa as fontes do sistema (Noto Sans, se existir; senão Segoe UI ou Arial).
set -euo pipefail
cd "$(dirname "$0")/.."

png=""
if [[ ${1:-} == --png ]]; then png=${2:?número do diapositivo}; fi

flags=(--headless --no-sandbox --disable-gpu --hide-scrollbars --virtual-time-budget=4000)
if [[ -n $png ]]; then
    out="presentation/.diapositivo-$png.png"   # temporário, movido para /tmp
    args=("${flags[@]}" --window-size=1280,720 --screenshot=OUT "file://ROOT/presentation/slides.html#$png")
else
    out="presentation/apresentacao.pdf"
    args=("${flags[@]}" --no-pdf-header-footer --print-to-pdf=OUT "file://ROOT/presentation/slides.html")
fi

chrome=$(command -v chromium || command -v chromium-browser || command -v google-chrome \
         || command -v google-chrome-stable || true)

if [[ -n $chrome && -z ${USE_DOCKER:-} ]] && "$chrome" --version >/dev/null 2>&1; then
    a=("${args[@]//OUT/$PWD/$out}"); a=("${a[@]//ROOT/$PWD}")
    "$chrome" "${a[@]}" 2>/dev/null
else
    command -v docker >/dev/null || { echo "é preciso o Chromium/Chrome ou o Docker" >&2; exit 1; }
    docker build -q -t msec-slides-render - >/dev/null <<'EOF'
FROM alpine:3.23
RUN apk add --no-cache chromium font-noto font-dejavu
EOF
    # O daemon do Docker pode não ver a pasta do projeto (Docker sem root): copia-se
    # o necessário para uma pasta temporária e traz-se o resultado de volta.
    stage=$(mktemp -d /tmp/msec-slides.XXXXXX)
    trap 'rm -rf "$stage"' EXIT
    mkdir -p "$stage/presentation" "$stage/report/figuras"
    cp presentation/slides.html "$stage/presentation/"
    cp report/figuras/iscte-logo.png "$stage/report/figuras/"
    chmod -R a+rwX "$stage"
    a=("${args[@]//OUT//w/$out}"); a=("${a[@]//ROOT//w}")
    docker run --rm --network none -e HOME=/tmp -v "$stage":/w \
        msec-slides-render chromium-browser "${a[@]}" 2>/dev/null
    cp "$stage/$out" "$out"
fi
if [[ -n $png ]]; then mv "$out" "/tmp/diapositivo-$png.png"; out="/tmp/diapositivo-$png.png"; fi
echo "$out"
