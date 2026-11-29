"""Algoritmo genético do plano de auditoria.

Cada indivíduo é um vetor binário. Cada bit liga ou desliga um detector em um
fluxo do gateway (checkout, conta, chat ou admin). A aptidão soma a severidade
coberta e desconta o estouro de latência e a ausência de um detector crítico.
A seleção é por torneio, o cruzamento é uniforme e a mutação inverte bits.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from cybersentinel.catalog import (
    DETECTORES,
    FLUXOS,
    ORCAMENTO_MS,
    PENALIDADE_CRITICA,
    PENALIDADE_POR_MS,
    por_id,
)


POPULACAO = 60
GERACOES = 80
TAXA_MUTACAO = 0.05
TAMANHO_TORNEIO = 3
ELITISMO = 2
TAXA_CRUZAMENTO = 0.9


@dataclass(frozen=True)
class Gene:
    fluxo: str
    detector_id: int


def montar_genes() -> list[Gene]:
    return [
        Gene(fluxo, detector.id)
        for detector in DETECTORES
        for fluxo in detector.fluxos
    ]


def _cobertura_do_fluxo(fluxo: str, cromossomo: list[int], genes: list[Gene]) -> tuple[int, int, set[int]]:
    detectores = por_id()
    severidade = 0
    custo = 0
    ligados: set[int] = set()
    for bit, gene in zip(cromossomo, genes):
        if not bit or gene.fluxo != fluxo:
            continue
        detector = detectores[gene.detector_id]
        severidade += detector.severidade
        custo += detector.custo_ms
        ligados.add(detector.id)
    return severidade, custo, ligados


def nota_do_fluxo(fluxo: str, cromossomo: list[int], genes: list[Gene]) -> float:
    severidade, custo, ligados = _cobertura_do_fluxo(fluxo, cromossomo, genes)
    excesso = max(0, custo - ORCAMENTO_MS)
    penalidade = excesso * PENALIDADE_POR_MS
    for detector in DETECTORES:
        if detector.critico and fluxo in detector.fluxos and detector.id not in ligados:
            penalidade += PENALIDADE_CRITICA
    return float(severidade - penalidade)


def aptidao(cromossomo: list[int], genes: list[Gene] | None = None) -> float:
    if genes is None:
        genes = montar_genes()
    if len(cromossomo) != len(genes):
        raise ValueError("O cromossomo precisa ter um bit por par fluxo-detector.")
    return sum(nota_do_fluxo(fluxo, cromossomo, genes) for fluxo in FLUXOS)


def selecionar_torneio(
    populacao: list[list[int]],
    notas: list[float],
    rng: random.Random,
    tamanho: int = TAMANHO_TORNEIO,
) -> list[int]:
    quantidade = min(tamanho, len(populacao))
    indices = rng.sample(range(len(populacao)), quantidade)
    melhor = max(indices, key=lambda indice: notas[indice])
    return populacao[melhor][:]


def cruzamento_uniforme(
    primeiro: list[int],
    segundo: list[int],
    rng: random.Random,
    probabilidade: float = 0.5,
) -> tuple[list[int], list[int]]:
    filho_a: list[int] = []
    filho_b: list[int] = []
    for bit_a, bit_b in zip(primeiro, segundo):
        if rng.random() < probabilidade:
            filho_a.append(bit_b)
            filho_b.append(bit_a)
        else:
            filho_a.append(bit_a)
            filho_b.append(bit_b)
    return filho_a, filho_b


def mutar(cromossomo: list[int], rng: random.Random, taxa: float = TAXA_MUTACAO) -> list[int]:
    return [1 - bit if rng.random() < taxa else bit for bit in cromossomo]


def evoluir(
    genes: list[Gene] | None = None,
    rng: random.Random | None = None,
    populacao: int = POPULACAO,
    geracoes: int = GERACOES,
    taxa_mutacao: float = TAXA_MUTACAO,
    tamanho_torneio: int = TAMANHO_TORNEIO,
    elitismo: int = ELITISMO,
    taxa_cruzamento: float = TAXA_CRUZAMENTO,
) -> tuple[list[int], float, list[float]]:
    genes = genes or montar_genes()
    rng = rng or random.Random()
    individuos = [[rng.randint(0, 1) for _ in genes] for _ in range(populacao)]
    historico: list[float] = []

    for _ in range(geracoes):
        notas = [aptidao(individuo, genes) for individuo in individuos]
        ordem = sorted(range(populacao), key=lambda indice: notas[indice], reverse=True)
        historico.append(notas[ordem[0]])
        proxima = [individuos[indice][:] for indice in ordem[:elitismo]]
        while len(proxima) < populacao:
            pai = selecionar_torneio(individuos, notas, rng, tamanho_torneio)
            mae = selecionar_torneio(individuos, notas, rng, tamanho_torneio)
            if rng.random() < taxa_cruzamento:
                filho_a, filho_b = cruzamento_uniforme(pai, mae, rng)
            else:
                filho_a, filho_b = pai[:], mae[:]
            proxima.append(mutar(filho_a, rng, taxa_mutacao))
            if len(proxima) < populacao:
                proxima.append(mutar(filho_b, rng, taxa_mutacao))
        individuos = proxima

    notas = [aptidao(individuo, genes) for individuo in individuos]
    indice_melhor = max(range(populacao), key=lambda indice: notas[indice])
    historico.append(notas[indice_melhor])
    return individuos[indice_melhor], notas[indice_melhor], historico


def melhor_plano_exaustivo(genes: list[Gene] | None = None) -> tuple[list[int], float]:
    """Ótimo da instância atual. Cada fluxo tem poucos detectores, então dá para enumerar."""

    genes = genes or montar_genes()
    indices = {fluxo: [] for fluxo in FLUXOS}
    for posicao, gene in enumerate(genes):
        indices[gene.fluxo].append(posicao)

    melhor = [0] * len(genes)
    for fluxo, posicoes in indices.items():
        melhor_local = [0] * len(genes)
        melhor_nota = float("-inf")
        for mascara in range(1 << len(posicoes)):
            candidato = [0] * len(genes)
            for deslocamento, posicao in enumerate(posicoes):
                candidato[posicao] = (mascara >> deslocamento) & 1
            nota = nota_do_fluxo(fluxo, candidato, genes)
            if nota > melhor_nota:
                melhor_nota = nota
                melhor_local = candidato
        for posicao in posicoes:
            melhor[posicao] = melhor_local[posicao]
    return melhor, aptidao(melhor, genes)


def descrever_plano(cromossomo: list[int], genes: list[Gene] | None = None) -> str:
    genes = genes or montar_genes()
    detectores = por_id()
    linhas = [f"Aptidão: {aptidao(cromossomo, genes):.1f}"]
    for fluxo in FLUXOS:
        severidade, custo, ligados = _cobertura_do_fluxo(fluxo, cromossomo, genes)
        linhas.append(
            f"Fluxo {fluxo}: {custo} ms de {ORCAMENTO_MS} ms, severidade {severidade}"
        )
        if not ligados:
            linhas.append("  - nenhum detector")
            continue
        for detector in DETECTORES:
            if detector.id in ligados and fluxo in detector.fluxos:
                marca = "crítico" if detector.critico else "opcional"
                linhas.append(
                    f"  - {detector.nome} ({detector.custo_ms} ms, "
                    f"severidade {detector.severidade}, {marca})"
                )
    return "\n".join(linhas)


def executar_experimento(semente: int = 42) -> dict:
    genes = montar_genes()
    melhor, nota, historico = evoluir(genes, random.Random(semente))

    rng_aleatorio = random.Random(semente + 1)
    aleatorio = [rng_aleatorio.randint(0, 1) for _ in genes]

    avaliacoes = POPULACAO * GERACOES
    rng_busca = random.Random(semente + 2)
    melhor_busca = [rng_busca.randint(0, 1) for _ in genes]
    melhor_nota_busca = aptidao(melhor_busca, genes)
    for _ in range(avaliacoes - 1):
        candidato = [rng_busca.randint(0, 1) for _ in genes]
        nota_candidato = aptidao(candidato, genes)
        if nota_candidato > melhor_nota_busca:
            melhor_busca = candidato
            melhor_nota_busca = nota_candidato

    otimo, nota_otima = melhor_plano_exaustivo(genes)
    return {
        "historico": historico,
        "cromossomo": melhor,
        "aptidao_ag": nota,
        "aptidao_aleatoria": aptidao(aleatorio, genes),
        "aptidao_busca_aleatoria": melhor_nota_busca,
        "aptidao_otima": nota_otima,
        "resumo_ag": descrever_plano(melhor, genes),
        "resumo_aleatorio": descrever_plano(aleatorio, genes),
        "resumo_otimo": descrever_plano(otimo, genes),
        "atingiu_otimo": nota == nota_otima,
        "avaliacoes": avaliacoes,
    }


def main() -> None:
    resultado = executar_experimento()
    print("Plano do algoritmo genético")
    print(resultado["resumo_ag"])
    print()
    print("Plano aleatório")
    print(resultado["resumo_aleatorio"])
    print()
    print(f"Aptidão do algoritmo genético: {resultado['aptidao_ag']:.1f}")
    print(f"Aptidão de um plano aleatório: {resultado['aptidao_aleatoria']:.1f}")
    print(
        "Aptidão da melhor busca aleatória "
        f"({resultado['avaliacoes']} sorteios): {resultado['aptidao_busca_aleatoria']:.1f}"
    )
    print(f"Aptidão do ótimo exaustivo por fluxo: {resultado['aptidao_otima']:.1f}")
    print("O algoritmo atingiu o ótimo." if resultado["atingiu_otimo"] else "O algoritmo ficou abaixo do ótimo.")


if __name__ == "__main__":
    main()
