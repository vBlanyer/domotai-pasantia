#!/usr/bin/env python3
"""Prueba rápida de conexión a Pepo (soresu-llm) y al cliente LLM del MDR.

Lee automáticamente `.env.pepo` en la raíz del repositorio (si existe), sin sobrescribir
variables ya exportadas en el entorno. Nunca imprime tu API key real en pantalla.

Uso:
  python3 lab/scripts/probar_pepo.py                # prueba el cliente real del MDR (sin deps extra)
  python3 lab/scripts/probar_pepo.py --openai       # prueba con `from openai import OpenAI` + httpx
  python3 lab/scripts/probar_pepo.py --curl         # muestra el comando curl (-H, -H, -d) equivalente
  python3 lab/scripts/probar_pepo.py --prompt "hola"
"""
import argparse
import json
import os
import shlex
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))


def cargar_env(ruta: Path) -> None:
    if not ruta.is_file():
        return
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#") or "=" not in linea:
            continue
        k, v = linea.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        os.environ.setdefault(k, v)


def _verificar_config():
    base_url = (os.environ.get("LLM_BASE_URL") or "").strip()
    api_key = (os.environ.get("LLM_API_KEY") or "").strip()
    modelo = (os.environ.get("LLM_MODELO") or "soresu-llm").strip()
    if not base_url or "TU_SERVIDOR_PEPO" in base_url:
        print("Error: rellena LLM_BASE_URL en .env.pepo antes de probar.", file=sys.stderr)
        sys.exit(2)
    if not api_key or "TU_API_KEY" in api_key:
        print("Error: rellena LLM_API_KEY en .env.pepo antes de probar.", file=sys.stderr)
        sys.exit(2)
    return base_url, api_key, modelo


def imprimir_curl(base_url: str, modelo: str, prompt: str) -> None:
    endpoint = base_url.rstrip("/")
    if not endpoint.endswith("/chat/completions"):
        endpoint = endpoint + ("/chat/completions" if endpoint.endswith("/v1") else "/v1/chat/completions")
    inseguro = (os.environ.get("LLM_TLS_INSEGURO") or "").strip().lower() in ("1", "true", "yes", "si")
    ca = (os.environ.get("LLM_TLS_CA") or "").strip()
    tls_flag = "-k " if inseguro else (f"--cacert {shlex.quote(ca)} " if ca else "")
    payload = json.dumps(
        {"model": modelo, "messages": [{"role": "user", "content": prompt}]},
        ensure_ascii=False,
    )
    print(
        f'set -a; . ./.env.pepo; set +a\n'
        f'curl {tls_flag}"{endpoint}" \\\n'
        f'  -H "Content-Type: application/json" \\\n'
        f'  -H "Authorization: Bearer $LLM_API_KEY" \\\n'
        f"  -d '{payload}'"
    )


def probar_openai(base_url: str, api_key: str, modelo: str, prompt: str) -> int:
    try:
        import httpx
        from openai import OpenAI
    except ImportError:
        print("Para usar --openai instala: pip install openai httpx", file=sys.stderr)
        return 1

    inseguro = (os.environ.get("LLM_TLS_INSEGURO") or "").strip().lower() in ("1", "true", "yes", "si")
    ca = (os.environ.get("LLM_TLS_CA") or "").strip()
    verify = False if inseguro else (ca if ca else True)

    http_client = httpx.Client(verify=verify, timeout=60.0)
    client = OpenAI(
        api_key=api_key,
        base_url=base_url,
        http_client=http_client,
    )
    r = client.chat.completions.create(
        model=modelo,
        messages=[{"role": "user", "content": prompt}],
    )
    print(r.choices[0].message.content)
    return 0


def probar_mdr(prompt: str) -> int:
    from prototipo.explicacion import justificador_llm

    salida = justificador_llm.generador_servidor(prompt, n_tokens=128, prioridad=True)
    if not salida:
        print("Sin respuesta válida del endpoint (revisa URL, API key o TLS en .env.pepo).", file=sys.stderr)
        return 1
    print(f"[MDR -> {justificador_llm._modelo_api_entorno() or 'llm'}]\n{salida}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Probar conexión a Pepo (soresu-llm)")
    parser.add_argument("--env", default=str(RAIZ / ".env.pepo"), help="Fichero de entorno (defecto: .env.pepo)")
    parser.add_argument("--prompt", default="hola", help="Mensaje de prueba")
    parser.add_argument("--openai", action="store_true", help="Usar SDK openai + httpx.Client")
    parser.add_argument("--curl", action="store_true", help="Imprimir comando curl (-H, -H, -d)")
    args = parser.parse_args()

    cargar_env(Path(args.env))
    base_url, api_key, modelo = _verificar_config()

    if args.curl:
        imprimir_curl(base_url, modelo, args.prompt)
        return 0
    if args.openai:
        return probar_openai(base_url, api_key, modelo, args.prompt)
    return probar_mdr(args.prompt)


if __name__ == "__main__":
    sys.exit(main())
