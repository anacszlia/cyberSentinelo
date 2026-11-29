# CyberSentinel

Gateway de pagamentos que detecta e bloqueia as vulnerabilidades do trabalho, com um notebook que classifica os eventos, monta o plano de auditoria e entrega o relatório.

O serviço web é o que sobe no Render. O notebook é o que roda no Colab. Os dois usam o mesmo catálogo e os mesmos eventos.

## Onde cada seção do trabalho aparece

- **2.2 Modelo da Hugging Face.** `notebooks/cybersentinel_orquestracao.ipynb` carrega `MoritzLaurer/mDeBERTa-v3-base-xnli-multilingual-nli-2mil7` e classifica os 14 eventos de `data/eventos_exemplo.json` nas seis categorias. Cada bloco impresso é uma entrada, a categoria esperada, a categoria prevista e a confiança.
- **2.3 Algoritmo genético.** A mesma implementação está na célula do notebook e em `cybersentinel/genetic.py`. O cromossomo é um vetor binário de pares fluxo-detector. A aptidão soma a severidade coberta e penaliza latência acima de 40 ms e detector crítico desligado. A seleção é torneio de 3, com elitismo. O cruzamento é uniforme. A mutação inverte bit. Com a semente 42 o algoritmo chega ao ótimo exaustivo desta instância (aptidão 113), acima de um plano aleatório (-1017) e da melhor busca aleatória com o mesmo número de avaliações (110).
- **2.4 CrewAI.** Quatro agentes em sequência: analista, classificadora, planejadora e relatora. As ferramentas chamam os eventos do repositório, o modelo e o algoritmo genético.

## Categorias

| Categoria | Vulnerabilidades |
| --- | --- |
| Controle de acesso | Acesso a /admin, IDOR, escalonamento de privilégios, mass assignment |
| Exposição de informações e credenciais | Chave de API, credencial de repositório, string de conexão |
| Falhas de lógica de negócio | Preço, quantidade, PIX, cupom |
| Autenticação e gerenciamento de sessões | Enumeração de códigos |
| Segurança de aplicações com IA | Prompt injection |
| Injeção de código | XSS |

Preço, papel e status do PIX são decididos no servidor. A requisição suspeita é recusada e registrada. A auditoria não devolve o texto do segredo, só o tipo do padrão encontrado.

## Rodar o gateway

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn apps.api.main:app --reload
```

A documentação interativa fica em `http://127.0.0.1:8000/docs`.

Contas de demonstração, senha `senha-demo`:

- `ana@loja.dev`, cliente
- `admin@loja.dev`, administrador

Produtos, em centavos: Camiseta Cyber (7990), Caneca Sentinel (3490), Plano Premium (4990). O cupom `BEMVINDO` dá 10% e só vale uma vez. O Premium da conta só liga depois que o webhook assinado confirma o pagamento do plano.

Para marcar um PIX como pago, a assinatura é o HMAC-SHA256 do JSON canônico (chaves ordenadas, sem espaços), no cabeçalho `X-Pix-Assinatura`. O segredo de demonstração é `demo-pix-secret`, também configurável por `PIX_WEBHOOK_SECRET`.

```python
import hmac, hashlib, json, urllib.request

segredo = b"demo-pix-secret"
corpo = {"pagamento_id": 1}
canonico = json.dumps(corpo, sort_keys=True, separators=(",", ":")).encode()
assinatura = hmac.new(segredo, canonico, hashlib.sha256).hexdigest()
```

`GET /audit/events` (e o alias `/auditoria/eventos`) exige o token da administradora.

Fora do Colab, o algoritmo genético também roda sozinho:

```bash
python -m cybersentinel.genetic
```

## Colab

Depois do push na branch `main`:

`https://colab.research.google.com/github/anacszlia/cyberSentinelo/blob/main/notebooks/cybersentinel_orquestracao.ipynb`

Rode as células em ordem. Para a equipe, crie um segredo `GROQ_API_KEY` ou `OPENAI_API_KEY`. O modelo e o algoritmo não usam essa chave. A primeira execução baixa o classificador.

## Render

O `render.yaml` descreve um serviço web Python 3.12. No painel: New, Blueprint, e o repositório. O build é `pip install -r requirements.txt` e o start é `uvicorn apps.api.main:app --host 0.0.0.0 --port $PORT`.

O estado fica na memória do processo. Um restart zera pedidos, sessões e auditoria. Não há banco e não há chave real. Quando o serviço estiver no ar, o segredo `CYBERSENTINEL_URL` no Colab faz a última célula ler a auditoria ao vivo.

## Layout

```text
apps/api/main.py                         gateway
cybersentinel/catalog.py                 14 vulnerabilidades, custos e severidades
cybersentinel/detectors.py               regras que bloqueiam
cybersentinel/genetic.py                 algoritmo genético
data/eventos_exemplo.json                entradas rotuladas do relatório
notebooks/cybersentinel_orquestracao.ipynb   Colab
requirements.txt                         Render
requirements-colab.txt                   modelo, algoritmo e equipe
render.yaml
```
