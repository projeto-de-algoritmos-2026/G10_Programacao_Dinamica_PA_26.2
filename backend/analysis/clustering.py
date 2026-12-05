"""Agrupamento por ligação média sobre a matriz de similaridade de um lote."""

from itertools import combinations
from statistics import fmean


def cluster_matrix(
    matrix: list[list[float | None]],
    labels: list[str],
    threshold: float,
) -> dict:
    """Agrupa até a maior distância de fusão admitida pelo limiar."""
    distances = {}
    for a, b in combinations(range(len(labels)), 2):
        similarity = matrix[a][b]
        if similarity is None:
            return {
                "method": "average_linkage",
                "threshold": threshold,
                "status": "missing_similarity",
                "pair": [labels[a], labels[b]],
            }
        distances[a, b] = distances[b, a] = 1 - similarity

    groups = [(index,) for index in range(len(labels))]
    while len(groups) > 1:
        distance, left, right = min(
            (fmean(distances[i, j] for i in a for j in b), a, b)
            for a, b in combinations(groups, 2)
        )
        if distance > threshold:
            break
        groups.remove(left)
        groups.remove(right)
        groups.append(tuple(sorted((*left, *right))))
        groups.sort()

    return {
        "method": "average_linkage",
        "threshold": threshold,
        "status": "clustered",
        "groups": [[labels[index] for index in group] for group in groups],
    }
