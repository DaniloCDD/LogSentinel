# LogSentinel

API local de análise de eventos de login com Java 21 e Spring Boot 4.1.3. Projeto para o desafio da DIO **Design Patterns com Java, dos clássicos GoF ao Spring Framework**.

Uma conta pode registrar um login às 3h da manhã e receber classificações diferentes conforme a política escolhida. A API separa as regras que identificam os alertas da decisão sobre a gravidade. Todas as decisões usam regras determinísticas.

## Execução local

Use JDK 21. Abra a pasta que contém `pom.xml`, `mvnw.cmd` e `.mvn`. O Wrapper baixa o Maven 3.9.9 na primeira execução, que requer acesso à internet.

**Windows com PowerShell**

```powershell
.\mvnw.cmd clean verify
java -jar target/logsentinel-1.2.0.jar
```

**Linux e macOS**

```sh
sh ./mvnw clean verify
java -jar target/logsentinel-1.2.0.jar
```

No IntelliJ, abra o próprio `pom.xml` como projeto Maven e selecione o JDK 21. Para iniciar pela IDE, execute `LogSentinelApplication` em vez do comando do JAR. O servidor escuta em `127.0.0.1:8080`.

## Demonstração em dois minutos

Abra demo.http em um cliente compatível e envie as requisições de cima para baixo com a aplicação recém-iniciada.

1. O login às 03h42 em Aracaju gera um alerta de horário e risco MEDIUM.
2. A política STRICT eleva o risco para HIGH com o mesmo tipo de alerta.
3. As quatro primeiras falhas geram apenas o alerta de horário. A quinta acrescenta EXCESSIVE_LOGIN_FAILURES e eleva o risco para HIGH.

4. A última requisição envia cinco falhas fora de ordem para `/logs/replay`. A resposta contém um evento suspeito. Repita o lote quantas vezes quiser.

Para repetir a sequência individual, reinicie a aplicação ou use horários posteriores com outro usuário. No terminal Bash, também é possível enviar as cinco falhas com este comando em uma instância nova.

```bash
for s in 01 02 03 04 05; do
  curl -sS http://127.0.0.1:8080/logs/analyze \
    -H 'Content-Type: application/json' \
    -d '{"ip":"192.0.2.10","username":"ana","event":"LOGIN_FAILED","timestamp":"2026-12-14T03:42:'"$s"'-03:00"}'
  echo
done
```

Resposta esperada na quinta falha

```json
{
  "risk": "HIGH",
  "suspicious": true,
  "alerts": ["EXCESSIVE_LOGIN_FAILURES", "ACCESS_OUTSIDE_ALLOWED_HOURS"]
}
```

## Contrato da API

POST /logs/analyze aceita JSON com ip (IPv4), username (1 a 80 caracteres, sem nomes em branco), event (LOGIN_FAILED ou LOGIN_SUCCESS) e timestamp (ISO 8601 com deslocamento UTC). O parâmetro opcional policy aceita STANDARD ou STRICT. Dados inválidos retornam HTTP 400.

| Alertas | STANDARD | STRICT |
| --- | --- | --- |
| Nenhum | LOW | LOW |
| Apenas horário | MEDIUM | HIGH |
| Excesso de falhas, com ou sem alerta de horário | HIGH | HIGH |

- O horário permitido começa às 08h e termina antes das 18h, todos os dias, no fuso America/Maceio. A regra considera sucessos e falhas.
- A contagem considera o par de usuário normalizado e IP. Uma falha de exatamente 60 segundos atrás já expirou. Um sucesso não zera a janela.
- O relógio usado é o do evento. Falhas anteriores à última do mesmo par recebem HTTP 400. Reenvios com o mesmo horário contam novamente.

## Análise de um lote histórico

`POST /logs/replay?policy=STANDARD` recebe de 1 a 500 eventos. O lote inteiro passa pela validação antes da análise. A API ordena por instante, mantém a ordem de envio nos empates e retorna o índice original a partir de zero. Cada lote usa uma janela independente.

```json
{
  "events": [
    {"ip":"192.0.2.10","username":"ana","event":"LOGIN_FAILED","timestamp":"2026-12-14T10:01:00-03:00"},
    {"ip":"192.0.2.10","username":"ana","event":"LOGIN_SUCCESS","timestamp":"2026-12-14T07:59:00-03:00"}
  ]
}
```

O relatório terá `total: 2` e `suspicious: 1`. O primeiro item de `results` terá `index: 1` porque o login das 07h59 ocorreu antes da falha das 10h01. Cada item contém a análise em `analysis`.

### Erros HTTP 400

| Código em `code` | Como corrigir |
| --- | --- |
| INVALID_FIELDS | Verifique a lista `fields`, inclusive posições como `events[2].ip`. |
| INVALID_BODY | Verifique o JSON, a data e o nome do evento. |
| INVALID_POLICY | Selecione STANDARD ou STRICT. |
| FUTURE_TIMESTAMP | Nos dois endpoints, o instante pode estar até 30 segundos à frente do servidor. Um único evento acima do limite invalida o lote. |
| OUT_OF_ORDER | Envie falhas em ordem cronológica por chave ou use o replay. |

## Configuração

Edite [application.properties](src/main/resources/application.properties) ou use variáveis de ambiente do Spring. Reinicie o serviço após as mudanças.

| Propriedade | Padrão | Função |
| --- | --- | --- |
| sentinel.threshold | 5 | Quantidade de falhas para alertar, de 1 a 1000 |
| sentinel.window | 60s | Janela calculada com o horário dos eventos |
| sentinel.zone | America/Maceio | Fuso de Aracaju |
| sentinel.opens / sentinel.closes | 08:00 / 18:00 | Início inclusivo e fim exclusivo. Aceita turnos que cruzam meia-noite |
| sentinel.max-keys | 10000 | Limite de pares de usuário e IP no fluxo individual |
| sentinel.idle-timeout | 30m | Expiração desde a última falha aceita, medida pelo tempo da aplicação |

## Onde estão os padrões

| Padrão | Código | Decisão |
| --- | --- | --- |
| Facade | SecurityFacade.analyze | O controlador faz uma chamada para executar as regras, classificar o risco e montar o resultado. |
| Chain of Responsibility | LogRule.checkNext, FailureRule e HoursRule | Cada regra avalia o evento e repassa à próxima. A cadeia acumula os alertas e interrompe a análise se a ordem temporal for inválida. |
| Strategy | RiskStrategy e Policy | Policy seleciona StandardStrategy ou StrictStrategy. A fachada recebe a estratégia pela interface e desconhece a política selecionada. |

Para estudar, coloque um breakpoint em LogController.analyze e acompanhe a quinta falha até StandardStrategy.classify. Depois altere apenas a política de uma requisição de sucesso fora do horário e observe quais partes do fluxo permanecem iguais.

## Concorrência e limites

Um método synchronized protege o HashMap. A cada falha, ele percorre as chaves e remove as expiradas. Se faltar espaço, remove a chave com atualização mais antiga. A varredura custa O(n) e as falhas de usuários distintos aguardam a mesma trava. Cada fila retém no máximo os últimos N instantes, sendo N o limite de falhas. Eventos mais antigos não alteram a decisão depois que N falhas mais recentes já ocorreram.

O histórico pode ser perdido por expiração, pressão de capacidade ou reinício. Uma chave removida volta a contar do zero. O replay usa um histórico temporário limitado ao tamanho do lote e ignora o tempo gasto para processá-lo.

O serviço é local, sem autenticação ou armazenamento persistente. Use dados fictícios. Os horários vêm do cliente e cada reenvio conta como novo evento. Várias instâncias precisariam compartilhar o histórico. Um alerta indica uma condição para revisão e não comprova um incidente.

## Testes e integração contínua

Os testes cobrem limites de tempo, isolamento de usuários e IPs, concorrência, turnos noturnos, expiração com relógio simulado, replay e validação HTTP. Para rodar apenas os testes no Windows, execute `.\mvnw.cmd test`. O [workflow](.github/workflows/ci.yml) executa `clean verify` no Linux e no Windows em pushes e pull requests.
