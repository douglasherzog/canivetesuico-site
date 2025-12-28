# canivetesuico-site

Plataforma interna para gestão de avaliações de segurança autorizadas (clientes, escopo, achados e recomendações).

## Como rodar

1. Crie um arquivo `.env` baseado em `.env.example` e defina `APP_PASSWORD`.
2. Crie e ative um virtualenv.
3. Instale dependências:

```bash
pip install -r requirements.txt
```

4. Rode:

```bash
python run.py
```

Acesse: http://127.0.0.1:5000
