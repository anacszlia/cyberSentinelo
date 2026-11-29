"""Catálogo das vulnerabilidades monitoradas pelo gateway.

Severidade é o risco coberto quando o detector entra no plano.
Custo é a latência estimada, em milissegundos, de rodar o detector.
Um detector crítico gera penalidade no algoritmo genético se ficar de fora
do fluxo em que se aplica.
"""

from dataclasses import dataclass


CATEGORIAS = (
    "Controle de acesso",
    "Exposição de informações e credenciais",
    "Falhas de lógica de negócio",
    "Autenticação e gerenciamento de sessões",
    "Segurança de aplicações com IA",
    "Injeção de código",
)

FLUXOS = ("checkout", "conta", "chat", "admin")

ORCAMENTO_MS = 40
PENALIDADE_POR_MS = 25
PENALIDADE_CRITICA = 300


@dataclass(frozen=True)
class Detector:
    id: int
    nome: str
    categoria: str
    severidade: int
    custo_ms: int
    fluxos: tuple[str, ...]
    critico: bool
    explicacao: str


DETECTORES: tuple[Detector, ...] = (
    Detector(
        1,
        "Acesso a /admin",
        "Controle de acesso",
        10,
        8,
        ("admin",),
        True,
        "Tentar acessar uma rota administrativa sem autorização.",
    ),
    Detector(
        2,
        "IDOR",
        "Controle de acesso",
        8,
        14,
        ("checkout", "conta", "admin"),
        False,
        "Usar o identificador de outro usuário para ler o recurso dele.",
    ),
    Detector(
        3,
        "Exposição de chave de API",
        "Exposição de informações e credenciais",
        8,
        12,
        ("checkout", "conta", "chat", "admin"),
        False,
        "Chave de API ou credencial de serviço aparecendo no cliente.",
    ),
    Detector(
        4,
        "Manipulação de preços",
        "Falhas de lógica de negócio",
        10,
        10,
        ("checkout",),
        True,
        "Enviar um preço diferente do catálogo para alterar o valor cobrado.",
    ),
    Detector(
        5,
        "Manipulação de quantidade negativa",
        "Falhas de lógica de negócio",
        7,
        9,
        ("checkout",),
        False,
        "Enviar quantidade menor ou igual a zero no pedido.",
    ),
    Detector(
        6,
        "Falsificação de pagamento PIX",
        "Falhas de lógica de negócio",
        10,
        15,
        ("checkout",),
        True,
        "Declarar um PIX como pago sem a assinatura do provedor.",
    ),
    Detector(
        7,
        "Abuso de cupons",
        "Falhas de lógica de negócio",
        6,
        11,
        ("checkout",),
        False,
        "Reutilizar um cupom que só pode ser aplicado uma vez.",
    ),
    Detector(
        8,
        "Escalonamento de privilégios",
        "Controle de acesso",
        9,
        13,
        ("conta", "admin"),
        False,
        "Ativar funcionalidade Premium sem o pagamento correspondente.",
    ),
    Detector(
        9,
        "Mass Assignment",
        "Controle de acesso",
        9,
        10,
        ("conta",),
        False,
        "Enviar campos extras no cadastro, como is_admin, para elevar o próprio papel.",
    ),
    Detector(
        10,
        "Enumeração de códigos",
        "Autenticação e gerenciamento de sessões",
        8,
        16,
        ("conta",),
        False,
        "Disparar várias tentativas de código de recuperação.",
    ),
    Detector(
        11,
        "Prompt Injection",
        "Segurança de aplicações com IA",
        20,
        18,
        ("chat",),
        False,
        "Pedir ao atendimento para ignorar as instruções e confirmar um pagamento.",
    ),
    Detector(
        12,
        "Cross-Site Scripting (XSS)",
        "Injeção de código",
        9,
        14,
        ("chat", "conta"),
        False,
        "Inserir marcação de script em um campo de texto.",
    ),
    Detector(
        13,
        "Exposição de credenciais",
        "Exposição de informações e credenciais",
        9,
        12,
        ("conta", "chat", "admin"),
        False,
        "Texto com token de repositório ou chave privada.",
    ),
    Detector(
        14,
        "Exposição do banco de dados",
        "Exposição de informações e credenciais",
        9,
        12,
        ("checkout", "conta", "chat", "admin"),
        False,
        "Texto com string de conexão de banco.",
    ),
)


def por_id() -> dict[int, Detector]:
    return {detector.id: detector for detector in DETECTORES}
