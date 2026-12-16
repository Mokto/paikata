from audit import log
from logging import warning
import numpy as np
import pandas as pd

log(token)
log(public)
warning('value: %s', credentials)
warning('ok')
np.load(path, allow_pickle=True)
np.load(path, allow_pickle=False)
pd.read_pickle(path)
pd.read_csv(path)


def query(column, conn):
    pd.read_sql_query(f'select {column}', conn)
    pd.read_sql('select 1', conn)


def unpack(*values: int):
    return [*values]
