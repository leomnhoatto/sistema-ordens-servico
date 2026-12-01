# Sistema de Gerenciamento de Ordens de Serviço

Projeto acadêmico de Aplicações Distribuídas — UNOESC.

## Integrantes
- Leonardo Medeiros Nhoatto
- Luan Cardoso
- Roan Poggere
- Jediel Eliezer de Oliveira

## Descrição
Adaptação da versão 9 do estudo de caso de vendas para assistência técnica. Utiliza FastAPI, Streamlit, SQLModel e SQLite. O modelo de ordem contém ID, cliente, equipamento, defeito, valor e status. Mantém a estrutura de autenticação OAuth2/JWT, scopes, refresh tokens, sessões e auditoria do roteiro.

## Instalação
No diretório do projeto, com Python instalado:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Execução
Em um terminal com o ambiente virtual ativo:

```powershell
python -m uvicorn backend_fastapi:app --reload
```

Em outro terminal, com o mesmo ambiente ativo:

```powershell
python -m streamlit run frontend_streamlit.py
```

Acesse http://localhost:8501. Documentação da API: http://127.0.0.1:8000/docs.

Login inicial de demonstração: `admin` / `admin123`. O banco `ordens.db` é criado automaticamente com dados fictícios. As credenciais e a chave JWT padrão são apenas para testes locais; não utilizar em produção.

## Testes sugeridos
Cadastrar, pesquisar, editar e excluir uma ordem; verificar persistência após reiniciar; cadastrar usuário comum e verificar restrições de exclusão e auditoria; testar login inválido, renovação de tokens, logout e expiração por inatividade. Consultar auditoria como administrador.

## Referência
Roteiro Estudo de Caso - Sistema Distribuído, versão 9, UNOESC.
