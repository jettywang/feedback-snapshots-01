from . import docx, conversion, options, images, transforms, underline, audit, results
from .raw_text import extract_raw_text_from_element
from .docx.style_map import write_style_map, read_style_map

__all__ = ["convert_to_html", "extract_raw_text", "images", "transforms", "underline", "audit"]


_undefined = object()


def convert_to_html(*args, **kwargs):
    return convert(*args, output_format="html", **kwargs)


def convert_to_markdown(*args, **kwargs):
    return convert(*args, output_format="markdown", **kwargs)


def convert(
    fileobj,
    transform_document=None,
    id_prefix=None,
    include_embedded_style_map=_undefined,
    external_file_access=_undefined,
    disabled_style_mappings=None,
    **kwargs
):
    if include_embedded_style_map is _undefined:
        include_embedded_style_map = True

    if transform_document is None:
        transform_document = lambda x: x

    include_embedded_style_map_was_enabled = include_embedded_style_map
    if include_embedded_style_map:
        kwargs["embedded_style_map"] = read_style_map(fileobj)

    if disabled_style_mappings is not None:
        kwargs["disabled_style_mappings"] = disabled_style_mappings

    if external_file_access is _undefined:
        external_file_access = False

    disabled_style_mappings_list = list(disabled_style_mappings or [])

    def convert_with_audit(convert_options):
        audit_options = {
            "include_default_style_map": convert_options.get("include_default_style_map", True),
            "include_embedded_style_map": include_embedded_style_map_was_enabled,
            "disabled_style_mappings": disabled_style_mappings_list,
        }
        def convert_document(document):
            conversion_result = conversion.convert_document_element_to_html(
                document,
                id_prefix=id_prefix,
                **convert_options
            )
            return _attach_style_audit_source(conversion_result, audit_options)

        return docx.read(fileobj, external_file_access=external_file_access).map(transform_document).bind(convert_document)

    return options.read_options(kwargs).bind(convert_with_audit)


def _attach_style_audit_source(result, audit_options):
    # Keep the conversion result stable while making the option source
    # visible alongside the per-paragraph mapping decisions.
    return results.Result(
        result.value,
        result.messages,
        audit.with_warnings(
            result.audit._replace(options=audit_options),
            result.messages,
        ),
    )


def extract_raw_text(fileobj):
    return docx.read(fileobj).map(extract_raw_text_from_element)


def embed_style_map(fileobj, style_map):
    write_style_map(fileobj, style_map)

def read_embedded_style_map(fileobj):
    return read_style_map(fileobj)
