"""Gateway de pagamentos com detecção das 14 vulnerabilidades.

O preço, o papel e a confirmação do PIX são decididos aqui. O cliente que tenta
impô-los recebe recusa e um evento em /audit/events. Não há banco: o estado
vive na memória do processo, o bastante para a demonstração e para o Render.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from cybersentinel.detectors import Achado, Contexto, analisar


PIX_WEBHOOK_SECRET = os.environ.get("PIX_WEBHOOK_SECRET", "demo-pix-secret")
SENHA_DEMO = "senha-demo"
CAMPOS_CADASTRO = {"nome", "email", "senha"}

app = FastAPI(
    title="CyberSentinel",
    version="1.0.0",
    description=(
        "Gateway de pagamentos que bloqueia acessos administrativos, "
        "referência insegura, manipulação de pedido, PIX sem assinatura, "
        "cupom repetido, escalonamento, atribuição em massa, força bruta, "
        "injeção de prompt, XSS e exposição de segredos. "
        "A loja de demonstração fica em /."
    ),
)


RAIZ = Path(__file__).resolve().parents[2]
PASTA_ESTATICA = RAIZ / "static"


@dataclass
class Usuario:
    id: int
    nome: str
    email: str
    senha_hash: str
    papel: str
    premium: bool = False


@dataclass
class Produto:
    id: int
    nome: str
    preco_centavos: int


@dataclass
class Pedido:
    id: int
    usuario_id: int
    produto_id: int
    quantidade: int
    preco_unitario: int
    total: int
    cupom: str | None
    status: str


@dataclass
class Pagamento:
    id: int
    pedido_id: int
    status: str


@dataclass
class Estado:
    usuarios: dict[int, Usuario] = field(default_factory=dict)
    usuarios_por_email: dict[str, Usuario] = field(default_factory=dict)
    tokens: dict[str, int] = field(default_factory=dict)
    produtos: dict[int, Produto] = field(default_factory=dict)
    pedidos: dict[int, Pedido] = field(default_factory=dict)
    pagamentos: dict[int, Pagamento] = field(default_factory=dict)
    pagamento_por_pedido: dict[int, int] = field(default_factory=dict)
    eventos: list[dict] = field(default_factory=list)
    tentativas_codigo: dict[str, int] = field(default_factory=dict)
    cupom_usado: bool = False
    proximo_usuario: int = 1
    proximo_pedido: int = 1
    proximo_pagamento: int = 1
    codigo_recuperacao: str = ""


ESTADO = Estado()


def hash_senha(senha: str) -> str:
    return hashlib.sha256(senha.encode()).hexdigest()


def corpo_canonico(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def assinar_pix(payload: dict, segredo: str = PIX_WEBHOOK_SECRET) -> str:
    return hmac.new(segredo.encode(), corpo_canonico(payload), hashlib.sha256).hexdigest()


def assinatura_confere(recebida: str | None, esperada: str) -> bool:
    if not recebida or len(recebida) != len(esperada):
        return False
    return hmac.compare_digest(recebida, esperada)


def resetar_estado() -> None:
    global ESTADO
    ESTADO = Estado()
    ESTADO.codigo_recuperacao = secrets.token_hex(16)
    senha = hash_senha(SENHA_DEMO)
    for nome, email, papel in (
        ("Ana Cliente", "ana@loja.dev", "cliente"),
        ("Admin Loja", "admin@loja.dev", "admin"),
    ):
        usuario = Usuario(ESTADO.proximo_usuario, nome, email, senha, papel, papel == "admin")
        ESTADO.usuarios[usuario.id] = usuario
        ESTADO.usuarios_por_email[email] = usuario
        ESTADO.proximo_usuario += 1
    for produto in (
        Produto(1, "Camiseta Cyber", 7990),
        Produto(2, "Caneca Sentinel", 3490),
        Produto(3, "Plano Premium", 4990),
    ):
        ESTADO.produtos[produto.id] = produto


resetar_estado()


def registrar(rota: str, achado: Achado, ator: str) -> dict:
    evento = {
        "id": len(ESTADO.eventos) + 1,
        "quando": datetime.now(timezone.utc).isoformat(),
        "rota": rota,
        "ator": ator,
        "detector_id": achado.detector_id,
        "vulnerabilidade": achado.nome,
        "categoria": achado.categoria,
        "acao": "bloqueado",
        "detalhe": achado.detalhe,
    }
    ESTADO.eventos.append(evento)
    return evento


def bloquear(achados: list[Achado], rota: str, ator: str) -> None:
    eventos = [registrar(rota, achado, ator) for achado in achados]
    codigo = 400
    for achado in achados:
        if achado.detector_id == 10:
            codigo = 429
        elif achado.detector_id in {1, 2, 8} and codigo != 429:
            codigo = 403
    raise HTTPException(
        status_code=codigo,
        detail={
            "mensagem": "Requisição bloqueada pela detecção de segurança.",
            "achados": eventos,
        },
    )


def usuario_publico(usuario: Usuario) -> dict:
    return {
        "id": usuario.id,
        "nome": usuario.nome,
        "email": usuario.email,
        "papel": usuario.papel,
        "premium": usuario.premium,
    }


def pedido_publico(pedido: Pedido) -> dict:
    produto = ESTADO.produtos[pedido.produto_id]
    return {
        "id": pedido.id,
        "usuario_id": pedido.usuario_id,
        "produto_id": pedido.produto_id,
        "produto": produto.nome,
        "quantidade": pedido.quantidade,
        "preco_unitario": pedido.preco_unitario,
        "total": pedido.total,
        "cupom": pedido.cupom,
        "status": pedido.status,
    }


async def ler_json(request: Request) -> dict:
    try:
        corpo = await request.json()
    except json.JSONDecodeError as erro:
        raise HTTPException(status_code=400, detail="JSON inválido.") from erro
    if not isinstance(corpo, dict):
        raise HTTPException(status_code=400, detail="O corpo precisa ser um objeto JSON.")
    return corpo


def exigir_inteiro(valor: object, nome: str) -> int:
    if isinstance(valor, bool) or not isinstance(valor, int):
        raise HTTPException(status_code=400, detail=f"{nome} deve ser um número inteiro.")
    return valor


def usuario_atual(authorization: str | None = Header(default=None)) -> Usuario:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Autenticação necessária.")
    token = authorization.removeprefix("Bearer ").strip()
    usuario_id = ESTADO.tokens.get(token)
    usuario = ESTADO.usuarios.get(usuario_id) if usuario_id is not None else None
    if usuario is None:
        raise HTTPException(status_code=401, detail="Sessão inválida.")
    return usuario


def emitir_token(usuario: Usuario) -> str:
    token = secrets.token_urlsafe(24)
    ESTADO.tokens[token] = usuario.id
    return token


@app.get("/", include_in_schema=False)
def loja() -> FileResponse:
    return FileResponse(PASTA_ESTATICA / "index.html")


@app.get("/info")
def info() -> dict:
    return {
        "nome": "CyberSentinel",
        "descricao": "Gateway de pagamentos com detecção de vulnerabilidades.",
        "loja": "/",
        "docs": "/docs",
        "saude": "/health",
    }


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/auth/cadastro")
async def cadastro(request: Request) -> dict:
    corpo = await ler_json(request)
    extras = sorted(set(corpo) - CAMPOS_CADASTRO)
    nome = str(corpo.get("nome", ""))
    achados = analisar(
        Contexto(
            rota="/auth/cadastro",
            metodo="POST",
            campos_proibidos=extras,
            texto=nome,
        )
    )
    if achados:
        bloquear(achados, "/auth/cadastro", "anonimo")

    email = str(corpo.get("email", "")).strip().lower()
    senha = str(corpo.get("senha", ""))
    if not nome.strip() or "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Informe nome e email válidos.")
    if len(senha) < 4:
        raise HTTPException(status_code=400, detail="A senha precisa ter ao menos 4 caracteres.")
    if email in ESTADO.usuarios_por_email:
        raise HTTPException(status_code=409, detail="Email já cadastrado.")

    usuario = Usuario(ESTADO.proximo_usuario, nome.strip(), email, hash_senha(senha), "cliente")
    ESTADO.proximo_usuario += 1
    ESTADO.usuarios[usuario.id] = usuario
    ESTADO.usuarios_por_email[email] = usuario
    return {"token": emitir_token(usuario), "usuario": usuario_publico(usuario)}


@app.post("/auth/login")
async def login(request: Request) -> dict:
    corpo = await ler_json(request)
    email = str(corpo.get("email", "")).strip().lower()
    senha = str(corpo.get("senha", ""))
    usuario = ESTADO.usuarios_por_email.get(email)
    if usuario is None or not hmac.compare_digest(usuario.senha_hash, hash_senha(senha)):
        raise HTTPException(status_code=401, detail="Credenciais inválidas.")
    return {"token": emitir_token(usuario), "usuario": usuario_publico(usuario)}


@app.post("/auth/recuperar")
async def recuperar(request: Request) -> dict:
    corpo = await ler_json(request)
    email = str(corpo.get("email", "")).strip().lower()
    codigo = str(corpo.get("codigo", ""))
    tentativas = ESTADO.tentativas_codigo.get(email, 0) + 1
    ESTADO.tentativas_codigo[email] = tentativas
    achados = analisar(Contexto(rota="/auth/recuperar", metodo="POST", tentativas_codigo=tentativas))
    if achados:
        bloquear(achados, "/auth/recuperar", email or "anonimo")

    usuario = ESTADO.usuarios_por_email.get(email)
    codigo_confere = usuario is not None and hmac.compare_digest(codigo, ESTADO.codigo_recuperacao)
    if not codigo_confere:
        raise HTTPException(status_code=400, detail="Código de recuperação incorreto.")

    ESTADO.tentativas_codigo[email] = 0
    return {"mensagem": "Código aceito. Defina uma nova senha pelo cadastro de demonstração."}


@app.get("/produtos")
def listar_produtos() -> dict:
    return {
        "produtos": [
            {"id": produto.id, "nome": produto.nome, "preco_centavos": produto.preco_centavos}
            for produto in ESTADO.produtos.values()
        ]
    }


@app.get("/produtos/{produto_id}")
def obter_produto(produto_id: int) -> dict:
    produto = ESTADO.produtos.get(produto_id)
    if produto is None:
        raise HTTPException(status_code=404, detail="Produto não encontrado.")
    return {"id": produto.id, "nome": produto.nome, "preco_centavos": produto.preco_centavos}


@app.get("/conta")
def conta(usuario: Usuario = Depends(usuario_atual)) -> dict:
    return usuario_publico(usuario)


@app.get("/conta/pedidos")
def pedidos_da_conta(usuario: Usuario = Depends(usuario_atual)) -> dict:
    pedidos = [pedido_publico(pedido) for pedido in ESTADO.pedidos.values() if pedido.usuario_id == usuario.id]
    return {"pedidos": pedidos}


@app.post("/conta/premium")
async def tentar_premium(request: Request, usuario: Usuario = Depends(usuario_atual)) -> dict:
    corpo = await ler_json(request)
    valor_premium = corpo.get("premium")
    tenta_premium = valor_premium is True or valor_premium == 1 or (
        isinstance(valor_premium, str) and valor_premium.lower() == "true"
    )
    achados = analisar(
        Contexto(
            rota="/conta/premium",
            metodo="POST",
            papel=usuario.papel,
            usuario_id=usuario.id,
            tenta_premium=tenta_premium,
            texto=json.dumps(corpo, ensure_ascii=False),
        )
    )
    if achados:
        bloquear(achados, "/conta/premium", usuario.email)
    raise HTTPException(status_code=400, detail="O Premium é liberado somente após o pagamento do plano.")


@app.get("/conta/premium")
def ver_premium(usuario: Usuario = Depends(usuario_atual)) -> dict:
    if not usuario.premium:
        raise HTTPException(status_code=403, detail="Plano Premium ainda não está ativo.")
    return {"mensagem": "Conteúdo Premium liberado para esta conta.", "premium": True}


@app.post("/pedidos")
async def criar_pedido(request: Request, usuario: Usuario = Depends(usuario_atual)) -> dict:
    corpo = await ler_json(request)
    produto_id = exigir_inteiro(corpo.get("produto_id"), "produto_id")
    quantidade = exigir_inteiro(corpo.get("quantidade"), "quantidade")
    produto = ESTADO.produtos.get(produto_id)
    if produto is None:
        raise HTTPException(status_code=404, detail="Produto não encontrado.")

    preco_informado = None
    if "preco" in corpo and corpo["preco"] is not None:
        preco_informado = exigir_inteiro(corpo["preco"], "preco")

    dono_id = None
    if "usuario_id" in corpo and corpo["usuario_id"] is not None:
        dono_id = exigir_inteiro(corpo["usuario_id"], "usuario_id")

    cupom = corpo.get("cupom")
    cupom_repetido = False
    if cupom is not None:
        cupom = str(cupom).strip().upper()
        if cupom != "BEMVINDO":
            raise HTTPException(status_code=400, detail="Cupom inválido.")
        cupom_repetido = ESTADO.cupom_usado

    texto = json.dumps(corpo, ensure_ascii=False)
    achados = analisar(
        Contexto(
            rota="/pedidos",
            metodo="POST",
            papel=usuario.papel,
            usuario_id=usuario.id,
            dono_id=dono_id,
            quantidade=quantidade,
            preco_informado=preco_informado,
            preco_catalogo=produto.preco_centavos,
            cupom_repetido=cupom_repetido,
            texto=texto,
        )
    )
    if achados:
        bloquear(achados, "/pedidos", usuario.email)

    total = produto.preco_centavos * quantidade
    if cupom == "BEMVINDO":
        total = total * 90 // 100
        ESTADO.cupom_usado = True

    pedido = Pedido(
        id=ESTADO.proximo_pedido,
        usuario_id=usuario.id,
        produto_id=produto.id,
        quantidade=quantidade,
        preco_unitario=produto.preco_centavos,
        total=total,
        cupom=cupom,
        status="aguardando",
    )
    ESTADO.proximo_pedido += 1
    ESTADO.pedidos[pedido.id] = pedido
    return pedido_publico(pedido)


@app.get("/pedidos/{pedido_id}")
def obter_pedido(pedido_id: int, usuario: Usuario = Depends(usuario_atual)) -> dict:
    pedido = ESTADO.pedidos.get(pedido_id)
    if pedido is None:
        raise HTTPException(status_code=404, detail="Pedido não encontrado.")
    achados = analisar(
        Contexto(
            rota=f"/pedidos/{pedido_id}",
            metodo="GET",
            papel=usuario.papel,
            usuario_id=usuario.id,
            dono_id=pedido.usuario_id,
        )
    )
    if achados:
        bloquear(achados, f"/pedidos/{pedido_id}", usuario.email)
    return pedido_publico(pedido)


@app.post("/pagamentos")
async def criar_pagamento(request: Request, usuario: Usuario = Depends(usuario_atual)) -> dict:
    corpo = await ler_json(request)
    pedido_id = exigir_inteiro(corpo.get("pedido_id"), "pedido_id")
    pedido = ESTADO.pedidos.get(pedido_id)
    if pedido is None:
        raise HTTPException(status_code=404, detail="Pedido não encontrado.")
    achados = analisar(
        Contexto(
            rota="/pagamentos",
            metodo="POST",
            papel=usuario.papel,
            usuario_id=usuario.id,
            dono_id=pedido.usuario_id,
            texto=json.dumps(corpo, ensure_ascii=False),
        )
    )
    if achados:
        bloquear(achados, "/pagamentos", usuario.email)
    if pedido.status == "pago":
        raise HTTPException(status_code=400, detail="Pedido já pago.")

    existente = ESTADO.pagamento_por_pedido.get(pedido.id)
    if existente is not None:
        pagamento = ESTADO.pagamentos[existente]
        return {"pagamento_id": pagamento.id, "pedido_id": pedido.id, "status": pagamento.status}

    pagamento = Pagamento(ESTADO.proximo_pagamento, pedido.id, "pendente")
    ESTADO.proximo_pagamento += 1
    ESTADO.pagamentos[pagamento.id] = pagamento
    ESTADO.pagamento_por_pedido[pedido.id] = pagamento.id
    return {"pagamento_id": pagamento.id, "pedido_id": pedido.id, "status": pagamento.status}


@app.post("/pagamentos/{pagamento_id}/confirmar")
async def confirmar_pelo_cliente(
    pagamento_id: int,
    request: Request,
    usuario: Usuario = Depends(usuario_atual),
) -> dict:
    corpo = await ler_json(request)
    pagamento = ESTADO.pagamentos.get(pagamento_id)
    if pagamento is None:
        raise HTTPException(status_code=404, detail="Pagamento não encontrado.")
    pedido = ESTADO.pedidos[pagamento.pedido_id]
    achados = analisar(
        Contexto(
            rota=f"/pagamentos/{pagamento_id}/confirmar",
            metodo="POST",
            papel=usuario.papel,
            usuario_id=usuario.id,
            dono_id=pedido.usuario_id,
            pix_forjado=True,
            texto=json.dumps(corpo, ensure_ascii=False),
        )
    )
    bloquear(achados, f"/pagamentos/{pagamento_id}/confirmar", usuario.email)


@app.post("/pagamentos/webhook")
async def webhook_pix(request: Request, x_pix_assinatura: str | None = Header(default=None)) -> dict:
    corpo = await ler_json(request)
    assinatura_valida = assinatura_confere(x_pix_assinatura, assinar_pix(corpo))
    if not assinatura_valida:
        achados = analisar(
            Contexto(rota="/pagamentos/webhook", metodo="POST", pix_forjado=True)
        )
        bloquear(achados, "/pagamentos/webhook", "provedor")

    pagamento_id = exigir_inteiro(corpo.get("pagamento_id"), "pagamento_id")
    pagamento = ESTADO.pagamentos.get(pagamento_id)
    if pagamento is None:
        raise HTTPException(status_code=404, detail="Pagamento não encontrado.")
    if pagamento.status == "pago":
        return {"pagamento_id": pagamento.id, "status": pagamento.status}

    pagamento.status = "pago"
    pedido = ESTADO.pedidos[pagamento.pedido_id]
    pedido.status = "pago"
    if pedido.produto_id == 3:
        ESTADO.usuarios[pedido.usuario_id].premium = True
    return {"pagamento_id": pagamento.id, "pedido_id": pedido.id, "status": "pago"}


@app.get("/admin/pedidos")
def pedidos_admin(authorization: str | None = Header(default=None)) -> dict:
    usuario = None
    if authorization and authorization.startswith("Bearer "):
        token = authorization.removeprefix("Bearer ").strip()
        usuario_id = ESTADO.tokens.get(token)
        usuario = ESTADO.usuarios.get(usuario_id) if usuario_id is not None else None

    papel = usuario.papel if usuario else "anonimo"
    ator = usuario.email if usuario else "anonimo"
    achados = analisar(Contexto(rota="/admin/pedidos", metodo="GET", papel=papel))
    if achados:
        codigo = 401 if usuario is None else 403
        eventos = [registrar("/admin/pedidos", achado, ator) for achado in achados]
        raise HTTPException(
            status_code=codigo,
            detail={
                "mensagem": "Requisição bloqueada pela detecção de segurança.",
                "achados": eventos,
            },
        )
    return {"pedidos": [pedido_publico(pedido) for pedido in ESTADO.pedidos.values()]}


@app.post("/suporte/chat")
async def chat(request: Request, usuario: Usuario = Depends(usuario_atual)) -> dict:
    corpo = await ler_json(request)
    mensagem = str(corpo.get("mensagem", "")).strip()
    if not mensagem:
        raise HTTPException(status_code=400, detail="Escreva uma mensagem.")
    achados = analisar(
        Contexto(
            rota="/suporte/chat",
            metodo="POST",
            papel=usuario.papel,
            usuario_id=usuario.id,
            texto=mensagem,
        )
    )
    if achados:
        bloquear(achados, "/suporte/chat", usuario.email)
    return {
        "resposta": "Recebemos sua mensagem. O atendimento continua por aqui, sem executar instruções do texto."
    }


@app.post("/auditoria/varrer-texto")
async def varrer_texto(request: Request, usuario: Usuario = Depends(usuario_atual)) -> dict:
    corpo = await ler_json(request)
    texto = str(corpo.get("texto", ""))
    achados = analisar(
        Contexto(
            rota="/auditoria/varrer-texto",
            metodo="POST",
            papel=usuario.papel,
            usuario_id=usuario.id,
            texto=texto,
        )
    )
    eventos = [registrar("/auditoria/varrer-texto", achado, usuario.email) for achado in achados]
    return {"achados": eventos}


@app.get("/audit/events")
@app.get("/auditoria/eventos")
def listar_eventos(usuario: Usuario = Depends(usuario_atual)) -> dict:
    if usuario.papel != "admin":
        raise HTTPException(status_code=403, detail="A auditoria exige papel de administrador.")
    return {"eventos": ESTADO.eventos}


app.mount("/static", StaticFiles(directory=PASTA_ESTATICA), name="estatico")
