from agents.parser_agent import ParserAgent

parser = ParserAgent()

logs = parser.load_logs("logs/alerts.json")

from pprint import pprint

for i in range(5):

    pprint(logs[i])

    print("="*50)

    print(len(logs))