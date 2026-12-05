import base64
import csv
import datetime
import json
import operator
import uuid
from decimal import Decimal
from functools import reduce
import re
from urllib.parse import urlparse

from peewee import *
from peewee import _StringField
from peewee import Alias
from peewee import BaseQuery
from peewee import ColumnBase
from peewee import CompoundSelectQuery
from peewee import CTE
from peewee import is_model
from peewee import Join
from peewee import ModelAlias
from peewee import Node
from peewee import RawQuery
from peewee import SelectBase
from peewee import WrappedNode
from playhouse.db_url import connect
from playhouse.migrate import migrate
from playhouse.migrate import SchemaMigrator
from playhouse.reflection import Introspector


class ExportPermissionError(PermissionError, ValueError):
    """Raised when an export would read from an unauthorized table."""


_SQL_SOURCE_RX = re.compile(
    r'(?i)(?:^\s|\b)FROM\s+[\w"`\[\]\.]+|'
    r'\bJOIN\s+[\w"`\[\]\.]+')


def _raw_sql_sources(node):
    sql = getattr(node, 'sql', None)
    if sql is None:
        sql = getattr(node, '_sql', None)
    if not isinstance(sql, str):
        return set()

    sources = set()
    for match in _SQL_SOURCE_RX.findall(sql):
        name = match.split()[-1].strip('"`[]')
        if name and name != '*':
            sources.add(name)
    return sources


def _query_table_name(source):
    """Return the name of the table a single query source reads from."""
    if isinstance(source, str):
        return source

    if is_model(source):
        return source._meta.table_name

    if isinstance(source, ModelAlias):
        return source.model._meta.table_name

    model = getattr(source, '_model', None)
    if model is not None:
        table_name = getattr(model._meta, 'table_name', None)
        if table_name is not None:
            return table_name

    table_name = getattr(source, '__name__', None)
    if isinstance(table_name, str):
        return table_name

    table_name = getattr(source, 'name', None)
    if isinstance(table_name, str):
        return table_name

    model = getattr(source, 'model', None)
    if model is not None:
        return model._meta.table_name

    return None


def _source_database(source):
    database = getattr(source, '_database', None)
    if database is not None:
        return database

    model = getattr(source, 'model', None)
    if model is None:
        model = getattr(source, '_model', None)
    if is_model(source):
        model = source
    if model is not None:
        return getattr(model._meta, 'database', None)

    return None


def _query_sources(node, seen=None, databases=None):
    """Collect the tables actually read by a query or expression node.

    Tables reachable through CTEs, aliases, derived tables and compound
    queries are reported too, because each one is read by the statement.
    """
    if seen is None:
        seen = set()
    if databases is None:
        databases = set()
    if isinstance(node, (str, bytes)) or node is None:
        return set()

    if isinstance(node, (list, tuple, set)):
        sources = set()
        for item in node:
            sources.update(_query_sources(item, seen, databases))
        return sources

    node_id = id(node)
    if node_id in seen:
        return set()
    seen.add(node_id)

    sources = set()

    # Models and concrete table sources are the actual tables a statement
    # reads.  Check them before any generic query/expression handling.
    if isinstance(node, (Table, ModelAlias)) or is_model(node):
        table_name = _query_table_name(node)
        if table_name is not None:
            sources.add(table_name)
        source_db = _source_database(node)
        if source_db is not None:
            databases.add(source_db)
        return sources

    if isinstance(node, BaseQuery):
        node_db = getattr(node, '_database', None)
        if node_db is not None:
            databases.add(node_db)
        cte_list = getattr(node, '_cte_list', None)
        if cte_list:
            for cte in cte_list:
                sources.update(_query_sources(cte, seen, databases))

    if isinstance(node, CTE):
        return _query_sources(node._query, seen, databases)

    if isinstance(node, CompoundSelectQuery):
        return (_query_sources(node.lhs, seen, databases) |
                _query_sources(node.rhs, seen, databases))

    if isinstance(node, SelectBase):
        for source in getattr(node, '_from_list', ()) or ():
            sources.update(_query_sources(source, seen, databases))
        # Subqueries can also appear in the projection or any clause that is
        # evaluated by the statement, so inspect them all.
        for attr in ('_where', '_having', '_returning', '_group_by',
                     '_order_by', '_windows'):
            value = getattr(node, attr, None)
            if value is not None:
                sources.update(_query_sources(value, seen, databases))
        return sources

    if isinstance(node, RawQuery) or isinstance(node, SQL):
        # Raw SQL cannot be fully parsed, but a clause naming a FROM/JOIN
        # table is attributable and must be authorized.  Unattributable raw
        # queries are refused by ExportPolicy.check().
        sources.update(_raw_sql_sources(node))
        return sources

    if isinstance(node, Join):
        return (_query_sources(node.lhs, seen, databases) |
                _query_sources(node.rhs, seen, databases))

    if isinstance(node, Alias):
        return _query_sources(node.node, seen, databases)

    if isinstance(node, WrappedNode):
        return _query_sources(node.node, seen, databases)

    if isinstance(node, Field):
        model = getattr(node, 'model', None)
        if model is not None:
            return {model._meta.table_name}
        return sources

    if isinstance(node, Column) and isinstance(node, ColumnBase):
        field = getattr(node, 'field', None)
        if field is not None and isinstance(field, Field):
            return {field.model._meta.table_name}
        return sources

    if isinstance(node, Node):
        # Inspect composite nodes (e.g. function calls, expressions) for
        # table references and nested queries.  A field may also carry a
        # subquery-like operand in composite expressions, so inspect all
        # node attributes before falling back to the field's own table.
        child_sources = set()
        for key, value in vars(node).items():
            if key in ('_database',):
                continue
            if isinstance(value, (Node, list, tuple, set)):
                child_sources.update(_query_sources(value, seen, databases))
        sources.update(child_sources)
        return sources

    return sources


def _get_query_sources(query):
    if isinstance(query, (list, tuple, set)):
        sources = set()
        for item in query:
            sources.update(_get_query_sources(item))
        return sources
    if not isinstance(query, Node):
        return set()
    sources = _query_sources(query)
    return sources


def _get_query_databases(query):
    if not isinstance(query, Node):
        return set()
    databases = set()
    _query_sources(query, databases=databases)
    return databases


class ExportPolicy(object):
    """Allow CSV/JSON exports only when every read table is registered.

    The policy is evaluated against the table sources of the query that is
    actually executed, not against a caller-supplied label or a prepared
    header.  A single policy is shared by all export formats.  When the
    policy is associated with a Dataset it is bound to that database, so a
    same-named table in another database is not covered by the same
    authorization.
    """

    def __init__(self, allowed_tables=None, database=None):
        self._allowed = set()
        self._database = database
        if allowed_tables is not None:
            if isinstance(allowed_tables, str):
                self.allow(allowed_tables)
            else:
                self.allow(*allowed_tables)

    @property
    def allowed_tables(self):
        return set(self._allowed)

    @property
    def database(self):
        return self._database

    def bind(self, database):
        if database is None:
            return self
        if self._database is None:
            self._database = database
        elif self._database is not database:
            raise ExportPermissionError(
                'Export policy is bound to a different database.')
        return self

    def allow(self, *tables):
        for table in tables:
            name = _query_table_name(table) if not isinstance(table, str) else table
            if name is not None:
                self._allowed.add(name)
        return self

    def deny(self, *tables):
        for table in tables:
            name = _query_table_name(table) if not isinstance(table, str) else table
            self._allowed.discard(name)
        return self

    def is_allowed(self, table):
        name = _query_table_name(table) if not isinstance(table, str) else table
        return name in self._allowed

    def check(self, query, database=None):
        if database is not None:
            self.bind(database)

        sources = _get_query_sources(query)
        if isinstance(query, RawQuery) or not sources:
            raise ExportPermissionError(
                'Export authorization cannot be established for this query.')

        if self._database is not None:
            databases = _get_query_databases(query)
            if any(db is not self._database for db in databases):
                raise ExportPermissionError(
                    'Export authorization is bound to a different database.')

        unauthorized = sources - self._allowed
        if unauthorized:
            names = ', '.join(sorted(unauthorized))
            raise ExportPermissionError(
                'Export is not authorized for table(s): %s.' % names)
        return sources

class DataSet(object):
    def __init__(self, url, include_views=False, export_policy=None,
                 allowed_export_tables=None, **kwargs):
        if isinstance(url, Database):
            self._database = url
            self._database_path = self._database.database
        else:
            parse_result = urlparse(url)
            self._database_path = parse_result.path[1:]

            # Connect to the database.
            self._database = connect(url)

        # Open a connection if one does not already exist.
        self._database.connect(reuse_if_open=True)

        # Export authorization is evaluated against the tables actually read
        # by the query being exported.  Policies are bound to this database,
        # so a same-named table elsewhere cannot reuse the registration.
        self._export_policy = self._normalize_export_policy(export_policy)
        if self._export_policy is not None:
            self._export_policy.bind(self._database)
        self._allowed_export_tables = allowed_export_tables

        # Introspect the database and generate models.
        self._introspector = Introspector.from_database(self._database)
        self._include_views = include_views
        self._model_kwargs = kwargs
        self._models = self._introspector.generate_models(
            skip_invalid=True,
            literal_column_names=True,
            include_views=self._include_views,
            **self._model_kwargs)
        self._migrator = SchemaMigrator.from_database(self._database)

        class BaseModel(Model):
            class Meta:
                database = self._database
        self._base_model = BaseModel
        self._export_formats = self.get_export_formats()
        self._import_formats = self.get_import_formats()

    def __repr__(self):
        return '<DataSet: %s>' % self._database_path

    def get_export_formats(self):
        return {
            'csv': CSVExporter,
            'json': JSONExporter,
            'tsv': TSVExporter}

    def get_import_formats(self):
        return {
            'csv': CSVImporter,
            'json': JSONImporter,
            'tsv': TSVImporter}

    def __getitem__(self, table):
        if table not in self._models and table in self.tables:
            self.update_cache(table)
        return Table(self, table, self._models.get(table))

    @property
    def tables(self):
        tables = self._database.get_tables()
        if self._include_views:
            tables += self.views
        return tables

    @property
    def views(self):
        return [v.name for v in self._database.get_views()]

    def __contains__(self, table):
        return table in self.tables

    def connect(self, reuse_if_open=False):
        self._database.connect(reuse_if_open=reuse_if_open)

    def close(self):
        self._database.close()

    def update_cache(self, table=None):
        if table:
            dependencies = [table]
            if table in self._models:
                model_class = self._models[table]
                dependencies.extend([
                    related._meta.table_name for _, related, _ in
                    model_class._meta.model_graph()])
            else:
                dependencies.extend(self.get_table_dependencies(table))
        else:
            dependencies = None  # Update all tables.
            self._models = {}
        updated = self._introspector.generate_models(
            skip_invalid=True,
            table_names=dependencies,
            literal_column_names=True,
            include_views=self._include_views,
            **self._model_kwargs)
        self._models.update(updated)

    def get_table_dependencies(self, table):
        stack = [table]
        accum = []
        seen = set()
        while stack:
            table = stack.pop()
            for fk_meta in self._database.get_foreign_keys(table):
                dest = fk_meta.dest_table
                if dest not in seen:
                    seen.add(dest)
                    stack.append(dest)
                    accum.append(dest)
        return accum

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if not self._database.is_closed():
            self.close()

    def query(self, sql, params=None):
        return self._database.execute_sql(sql, params)

    def transaction(self):
        return self._database.atomic()

    def _check_arguments(self, filename, file_obj, format, format_dict):
        if filename and file_obj:
            raise ValueError('file is over-specified. Please use either '
                             'filename or file_obj, but not both.')
        if not filename and not file_obj:
            raise ValueError('A filename or file-like object must be '
                             'specified.')
        if format not in format_dict:
            valid_formats = ', '.join(sorted(format_dict.keys()))
            raise ValueError('Unsupported format "%s". Use one of %s.' % (
                format, valid_formats))

    @property
    def export_policy(self):
        if self._export_policy is None:
            if self._allowed_export_tables is not None:
                self._export_policy = ExportPolicy(self._allowed_export_tables,
                                                  self._database)
            else:
                return None
        return self._export_policy

    @export_policy.setter
    def export_policy(self, policy):
        self._export_policy = self._normalize_export_policy(policy)

    @staticmethod
    def _normalize_export_policy(policy):
        if policy is None or isinstance(policy, ExportPolicy):
            return policy
        return ExportPolicy(policy)

    def check_export(self, query, policy=None):
        policy = self.export_policy if policy is None else policy
        policy = self._normalize_export_policy(policy)
        if policy is not None:
            policy.check(query, database=self._database)

    def freeze(self, query, format='csv', filename=None, file_obj=None,
               encoding='utf8', iso8601_datetimes=False, base64_bytes=False,
               export_policy=None, **kwargs):
        self._check_arguments(filename, file_obj, format, self._export_formats)
        policy = self.export_policy if export_policy is None else export_policy
        policy = self._normalize_export_policy(policy)

        # Authorize before opening an output file or touching rows, so a
        # denied export cannot leave a partial artifact behind.
        if policy is not None:
            policy.check(query, database=self._database)

        if filename:
            file_obj = open(filename, 'w', encoding=encoding)

        try:
            exporter = self._export_formats[format](
                query,
                exporter_policy=policy,
                exporter_database=self._database,
                iso8601_datetimes=iso8601_datetimes,
                base64_bytes=base64_bytes)

            exporter.export(file_obj, **kwargs)
        finally:
            if filename:
                file_obj.close()

    def thaw(self, table, format='csv', filename=None, file_obj=None,
             strict=False, encoding='utf8', iso8601_datetimes=False,
             base64_bytes=False, **kwargs):
        self._check_arguments(filename, file_obj, format, self._import_formats)
        if filename:
            file_obj = open(filename, 'r', encoding=encoding)

        importer = self._import_formats[format](
            self[table],
            strict=strict,
            iso8601_datetimes=iso8601_datetimes,
            base64_bytes=base64_bytes)

        count = importer.load(file_obj, **kwargs)

        if filename:
            file_obj.close()

        return count


class Table(object):
    def __init__(self, dataset, name, model_class):
        self.dataset = dataset
        self.name = name
        if model_class is None:
            model_class = self._create_model()
            model_class.create_table()
            self.dataset._models[name] = model_class

    @property
    def model_class(self):
        return self.dataset._models[self.name]

    def __repr__(self):
        return '<Table: %s>' % self.name

    def __len__(self):
        return self.find().count()

    def __iter__(self):
        return iter(self.find().iterator())

    def _create_model(self):
        class Meta:
            table_name = self.name
        return type(
            str(self.name),
            (self.dataset._base_model,),
            {'Meta': Meta})

    def create_index(self, columns, unique=False):
        index = ModelIndex(self.model_class, columns, unique=unique)
        self.model_class.add_index(index)
        self.dataset._database.execute(index)

    def _guess_field_type(self, value):
        if isinstance(value, str):
            return TextField
        if isinstance(value, (datetime.date, datetime.datetime)):
            return DateTimeField
        elif value is True or value is False:
            return BooleanField
        elif isinstance(value, int):
            return IntegerField
        elif isinstance(value, float):
            return FloatField
        elif isinstance(value, Decimal):
            return DecimalField
        return TextField

    @property
    def columns(self):
        return [f.name for f in self.model_class._meta.sorted_fields]

    def _migrate_new_columns(self, data):
        new_keys = set(data) - set(self.model_class._meta.fields)
        new_keys -= set(self.model_class._meta.columns)
        if new_keys:
            operations = []
            for key in new_keys:
                field_class = self._guess_field_type(data[key])
                field = field_class(null=True)
                operations.append(
                    self.dataset._migrator.add_column(self.name, key, field))
                field.bind(self.model_class, key)

            migrate(*operations)

            self.dataset.update_cache(self.name)

    def __getitem__(self, item):
        try:
            return self.model_class[item]
        except self.model_class.DoesNotExist:
            pass

    def __setitem__(self, item, value):
        if not isinstance(value, dict):
            raise ValueError('Table.__setitem__() value must be a dict')

        pk = self.model_class._meta.primary_key
        value[pk.name] = item

        try:
            with self.dataset.transaction() as txn:
                self.insert(**value)
        except IntegrityError:
            self.dataset.update_cache(self.name)
            self.update(columns=[pk.name], **value)

    def __delitem__(self, item):
        del self.model_class[item]

    def insert(self, **data):
        self._migrate_new_columns(data)
        return self.model_class.insert(**data).execute()

    def _apply_where(self, query, filters, conjunction=None):
        conjunction = conjunction or operator.and_
        if filters:
            expressions = [
                (self.model_class._meta.fields[column] == value)
                for column, value in filters.items()]
            query = query.where(reduce(conjunction, expressions))
        return query

    def update(self, columns=None, conjunction=None, **data):
        self._migrate_new_columns(data)
        filters = {}
        if columns:
            for column in columns:
                filters[column] = data.pop(column)

        return self._apply_where(
            self.model_class.update(**data),
            filters,
            conjunction).execute()

    def _query(self, **query):
        return self._apply_where(self.model_class.select(), query)

    def find(self, **query):
        return self._query(**query).dicts()

    def find_one(self, **query):
        return self.find(**query).get_or_none()

    def all(self):
        return self.find()

    def delete(self, **query):
        return self._apply_where(self.model_class.delete(), query).execute()

    def freeze(self, *args, **kwargs):
        return self.dataset.freeze(self.all(), *args, **kwargs)

    def thaw(self, *args, **kwargs):
        return self.dataset.thaw(self.name, *args, **kwargs)


class Exporter(object):
    def __init__(self, query, iso8601_datetimes=False, base64_bytes=False,
                 exporter_policy=None, exporter_database=None):
        self.query = query
        self.iso8601_datetimes = iso8601_datetimes
        self.base64_bytes = base64_bytes
        self.exporter_policy = exporter_policy
        self.exporter_database = exporter_database

    def _check_export(self):
        if self.exporter_policy is not None:
            self.exporter_policy.check(
                self.query, database=self.exporter_database)

    def _export_value(self, value):
        if isinstance(value, _datetime_types):
            return value.isoformat() if self.iso8601_datetimes else str(value)
        elif isinstance(value, (Decimal, uuid.UUID)):
            return str(value)
        elif isinstance(value, bytes):
            if self.base64_bytes:
                return base64.urlsafe_b64encode(value).decode('utf8')
            return value.hex()
        return value

    def export(self, file_obj):
        raise NotImplementedError


_datetime_types = (datetime.datetime, datetime.date, datetime.time)


class JSONExporter(Exporter):
    def _make_default(self):
        def default(o):
            value = self._export_value(o)
            if value is o:
                raise TypeError('Unable to serialize %r as JSON' % o)
            return value
        return default

    def export(self, file_obj, **kwargs):
        self._check_export()
        json.dump(
            list(self.query),
            file_obj,
            default=self._make_default(),
            **kwargs)


class CSVExporter(Exporter):
    def export(self, file_obj, header=True, **kwargs):
        self._check_export()
        writer = csv.writer(file_obj, **kwargs)
        tuples = self.query.tuples().execute()
        tuples.initialize()
        if header and getattr(tuples, 'columns', None):
            writer.writerow(tuples.columns)
        for row in tuples:
            writer.writerow([self._export_value(value) for value in row])


class TSVExporter(CSVExporter):
    def export(self, file_obj, header=True, **kwargs):
        kwargs.setdefault('delimiter', '\t')
        return super(TSVExporter, self).export(file_obj, header, **kwargs)


class Importer(object):
    def __init__(self, table, strict=False, iso8601_datetimes=False,
                 base64_bytes=False):
        self.table = table
        self.strict = strict
        self.iso8601_datetimes = iso8601_datetimes
        self.base64_bytes = base64_bytes

        model = self.table.model_class
        self.columns = dict(model._meta.columns)
        self.columns.update(model._meta.fields)

    def _import_value(self, field, value):
        if value is None:
            return value
        if isinstance(field, DateTimeField) and self.iso8601_datetimes:
            value = datetime.datetime.fromisoformat(value)
        elif isinstance(field, DateField) and self.iso8601_datetimes:
            value = datetime.date.fromisoformat(value)
        elif isinstance(field, BlobField):
            if self.base64_bytes:
                value = base64.urlsafe_b64decode(value.encode('utf8'))
            else:
                value = bytes.fromhex(value)
        return field.python_value(value)

    def load(self, file_obj):
        raise NotImplementedError


class JSONImporter(Importer):
    def load(self, file_obj, **kwargs):
        data = json.load(file_obj, **kwargs)
        count = 0

        for row in data:
            obj = {}
            for key in row:
                field = self.columns.get(key)
                if field is not None:
                    obj[key] = self._import_value(field, row[key])
                elif not self.strict:
                    obj[key] = row[key]

            if obj:
                self.table.insert(**obj)
                count += 1

        return count


class CSVImporter(Importer):
    def load(self, file_obj, header=True, **kwargs):
        count = 0
        reader = (row for row in csv.reader(file_obj, **kwargs) if row)

        header_fields = []
        if header:
            try:
                header_keys = next(reader)
            except StopIteration:
                return count

            for idx, key in enumerate(header_keys):
                if key in self.columns or not self.strict:
                    header_fields.append((idx, key, self.columns.get(key)))
        else:
            fields = self.table.model_class._meta.sorted_fields
            for idx, field in enumerate(fields):
                header_fields.append((idx, field.name, field))

        if not header_fields:
            return count

        for row in reader:
            obj = {}
            for idx, name, field in header_fields:
                value = row[idx]
                if field is None:
                    obj[name] = value
                    continue

                # CSV has no null, treat empty as NULL for non-text fields.
                if value == '' and not isinstance(field, _StringField):
                    value = None
                elif isinstance(field, BooleanField):
                    value = value.lower() in ('1', 't', 'true', 'y', 'yes')
                obj[field.name] = self._import_value(field, value)

            self.table.insert(**obj)
            count += 1

        return count


class TSVImporter(CSVImporter):
    def load(self, file_obj, header=True, **kwargs):
        kwargs.setdefault('delimiter', '\t')
        return super(TSVImporter, self).load(file_obj, header, **kwargs)
