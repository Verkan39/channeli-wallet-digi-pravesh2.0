from django.apps import AppConfig


class DataSourceConfig(AppConfig):
    """Where the issuer reads person attributes from.

    Holds the seeded mirror of Channel i's kernel models and the `DataSource`
    interface that the rest of the issuer depends on.
    """

    name = "issuer.datasource"
    label = "datasource"
    verbose_name = "Seeded Channel i data"
