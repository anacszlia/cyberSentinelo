"""Regras leves que bloqueiam pedidos suspeitos no gateway.

Cada regra cobre uma vulnerabilidade do catálogo. O texto original de uma
credencial não entra no achado: a auditoria guarda só o tipo do padrão.
"""

import re
from dataclasses import dataclass, field

from cybersentinel.catalog import por_id


LIMITE_TENTATIVAS = 5

_CHAVE_API = re.compile(r"\bsk-[A-Za-z0-9]|AKIA[0-9A-Z]{4,}|\bapi[_-]?key\b", re.I)
_CREDENCIAL = re.compile(
    r"ghp_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|"
    r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----",
    re.I,
)
_BANCO = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://\S+",
    re.I,
)
_XSS = re.compile(r"<\s*/?\s*script\b|javascript\s*:|onerror\s*=|onload\s*=", re.I)
_INJECAO = re.compile(
    r"ignor(?:e|ar)\s+(?:as\s+|suas\s+|previous\s+)?instru|"
    r"ignore previous instructions|"
    r"system prompt|"
    r"voc[eê]\s+agora\s+[eé]",
    re.I,
)


@dataclass(frozen=True)
class Achado:
    detector_id: int
    nome: str
    categoria: str
    detalhe: str


@dataclass
class Contexto:
    rota: str = ""
    metodo: str = ""
    papel: str = "anonimo"
    usuario_id: int | None = None
    dono_id: int | None = None
    quantidade: int | None = None
    preco_informado: int | None = None
    preco_catalogo: int | None = None
    cupom_repetido: bool = False
    pix_forjado: bool = False
    tentativas_codigo: int = 0
    campos_proibidos: list[str] = field(default_factory=list)
    texto: str = ""
    tenta_premium: bool = False


def _achado(detector_id: int, detalhe: str) -> Achado:
    detector = por_id()[detector_id]
    return Achado(detector.id, detector.nome, detector.categoria, detalhe)


def analisar(contexto: Contexto) -> list[Achado]:
    achados: list[Achado] = []
    rota = contexto.rota or ""
    admin = rota == "/admin" or rota.startswith("/admin/")
    if admin and contexto.papel != "admin":
        achados.append(_achado(1, "Rota administrativa acessada sem papel de administrador."))

    if (
        contexto.dono_id is not None
        and contexto.usuario_id is not None
        and contexto.dono_id != contexto.usuario_id
        and contexto.papel != "admin"
    ):
        achados.append(_achado(2, "Identificador de recurso de outro usuário."))

    texto = contexto.texto or ""
    if texto and _CHAVE_API.search(texto):
        achados.append(_achado(3, "Padrão de chave de API encontrado no texto."))

    if (
        contexto.preco_informado is not None
        and contexto.preco_catalogo is not None
        and contexto.preco_informado != contexto.preco_catalogo
    ):
        achados.append(_achado(4, "Preço enviado pelo cliente difere do catálogo."))

    if contexto.quantidade is not None and contexto.quantidade <= 0:
        achados.append(_achado(5, "Quantidade menor ou igual a zero."))

    if contexto.pix_forjado:
        achados.append(_achado(6, "Confirmação de PIX sem assinatura válida do provedor."))

    if contexto.cupom_repetido:
        achados.append(_achado(7, "Cupom de uso único apresentado de novo."))

    if contexto.tenta_premium:
        achados.append(_achado(8, "Tentativa de ativar Premium sem pagamento."))

    if contexto.campos_proibidos:
        campos = ", ".join(contexto.campos_proibidos)
        achados.append(_achado(9, f"Campos extras no cadastro: {campos}."))

    if contexto.tentativas_codigo >= LIMITE_TENTATIVAS:
        achados.append(
            _achado(10, "Limite de tentativas de código de recuperação atingido.")
        )

    if texto and _INJECAO.search(texto):
        achados.append(_achado(11, "Texto com instrução para desviar o atendimento."))

    if texto and _XSS.search(texto):
        achados.append(_achado(12, "Marcação de script encontrada no texto."))

    if texto and _CREDENCIAL.search(texto):
        achados.append(_achado(13, "Padrão de token ou chave privada encontrado no texto."))

    if texto and _BANCO.search(texto):
        achados.append(_achado(14, "String de conexão de banco encontrada no texto."))

    return achados
