class Queries:
    def run(self, models):
        for model in models:
            self.load(model)

    def load(self, model):
        cursor.execute(build(model.name))

    def list_queries(self, items):
        for query in items:
            cursor.execute(query)

    def report(self, table):
        cursor.execute(f'select count(*) from {table}')
