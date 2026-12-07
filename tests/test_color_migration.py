"""Migration checks for tinycss2's report-generator color pipeline.

The report generator parses colors from declarations, writes the declaration
back to CSS, and reparses it.  These tests drive that real path for both the
legacy ``color3`` entry point and the ``color4`` entry point, then classify
what each entry accepts and evaluate translucent hint text readability on
two backgrounds.

Every input is produced from a fixed seed, so a minimal failure can be copied
into ``REPRO`` below and rerun on its own.
"""

import random
from colorsys import hls_to_rgb

import pytest

from tinycss2 import parse_one_declaration
from tinycss2.color3 import RGBA, parse_color as parse_color3
from tinycss2.color4 import Color, parse_color as parse_color4

ENTRIES = (('color3', parse_color3), ('color4', parse_color4))

BACKGROUNDS = {
    # RGB channels are 0..1 floats, as in tinycss2's RGBA / Color objects.
    'white': (1.0, 1.0, 1.0),
    'slate': (31 / 255, 41 / 255, 55 / 255),
}

# Small hint text must reach 4.5:1 (WCAG AA normal text).
MIN_CONTRAST = 4.5
# Allow for floating-point noise only; the selected samples are further from
# 4.5 than this by a wide margin in at least one component.
RATIO_TOLERANCE = 1e-6


def _parts(value):
    """Return ``(space, coordinates, alpha)`` for a parsed color."""
    if isinstance(value, RGBA):
        return 'srgb', tuple(value[:3]), value.alpha
    if isinstance(value, Color):
        return value.space, tuple(value.coordinates), value.alpha
    return None


def _signature(value):
    """Explicit, alpha-including signature.

    ``Color.__eq__`` compares only space and coordinates (not alpha), so
    comparing ``Color`` objects directly would hide a dropped alpha channel.
    """
    if value is None or isinstance(value, str):
        return value
    space, coordinates, alpha = _parts(value)
    return space, tuple(
        None if coordinate is None else round(coordinate, 12)
        for coordinate in coordinates), round(alpha, 12)


def _srgb_rgba(value):
    """Normalize any parsed color to sRGB ``(r, g, b, a)`` floats."""
    space, coordinates, alpha = _parts(value)
    if space != 'srgb':
        converted = value.to('srgb')
        coordinates = converted.coordinates
    return (*coordinates, alpha)


def _channel_to_srgb(value):
    """Linearize one 0..1 sRGB channel per CSS Color 4 / WCAG."""
    return value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4


def _relative_luminance(rgb):
    red, green, blue = (_channel_to_srgb(channel) for channel in rgb)
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def _composite(foreground, background, alpha):
    return tuple(
        alpha * fg + (1 - alpha) * bg
        for fg, bg in zip(foreground, background))


def _contrast_ratio(first, second):
    darker, lighter = sorted(
        (_relative_luminance(first), _relative_luminance(second)))
    return (lighter + 0.05) / (darker + 0.05)


def _declaration_token(css):
    """Parse ``color: <css>`` exactly like the report generator does."""
    declaration = parse_one_declaration(f'color:{css}')
    assert declaration is not None and declaration.type == 'declaration', (
        f'not a declaration: {css!r}')
    assert len(declaration.value) == 1, (
        f'expected one value token for {css!r}, got {declaration.value!r}')
    return declaration, declaration.value[0]


def _parse_both_from_declaration(css):
    """Parse ``css`` as a declaration value with each entry point."""
    declaration, token = _declaration_token(css)
    return declaration, token, {
        name: entry(token) for name, entry in ENTRIES}


def _write_back_and_reparse(declaration, entry):
    """Run parse -> write CSS -> reparse and return both parsed values."""
    before = entry(declaration.value[0])
    written = declaration.serialize()
    reparsed = parse_one_declaration(written)
    assert reparsed is not None and reparsed.type == 'declaration'
    assert len(reparsed.value) == 1, (
        f'write-back produced {reparsed.value!r} for {written!r}')
    return written, before, entry(reparsed.value[0])


def _repeatable_cases():
    """Build the fixed-seed, syntax-owned corpus.

    Values are computed from the same integers used to build the CSS text, so
    the whole test does not depend on parser output to decide expected values.
    """
    rng = random.Random(20261208)
    cases = []

    for _ in range(6):
        red, green, blue, alpha = (rng.randrange(256) for _ in range(4))
        cases.append((
            'hex', f'#{red:02x}{green:02x}{blue:02x}{alpha:02x}',
            (red / 255, green / 255, blue / 255, alpha / 255)))

    for _ in range(4):
        red, green, blue = (rng.randrange(256) for _ in range(3))
        cases.append((
            'rgb', f'rgb({red}, {green}, {blue})',
            (red / 255, green / 255, blue / 255, 1.0)))

    for _ in range(4):
        red, green, blue = (rng.randrange(256) for _ in range(3))
        alpha = rng.randrange(10, 96) / 100
        cases.append((
            'rgba', f'rgba({red}, {green}, {blue}, {alpha})',
            (red / 255, green / 255, blue / 255, alpha)))

    for _ in range(3):
        hue = rng.randrange(360)
        saturation = rng.randrange(101)
        lightness = rng.randrange(101)
        alpha = rng.randrange(10, 96) / 100
        expected_rgb = hls_to_rgb(hue / 360, lightness / 100, saturation / 100)
        cases.append((
            'hsla', f'hsla({hue}, {saturation}%, {lightness}%, {alpha})',
            (*expected_rgb, alpha)))

    for _ in range(3):
        red, green, blue = (rng.randrange(101) for _ in range(3))
        alpha = rng.randrange(10, 96) / 100
        cases.append((
            'rgba-percentage',
            f'rgba({red}%, {green}%, {blue}%, {alpha})',
            (red / 100, green / 100, blue / 100, alpha)))

    return cases


SHARED_CASES = _repeatable_cases()

# Acceptance categories, verified against both real entry points.
BOTH_ENTRIES = [
    '#369', '#3698', '#11223344', 'rgb(51, 102, 153)', 'rgba(51, 102, 153, .5)',
    'rgba(20%, 40%, 60%, 0.5)', 'hsl(210, 25%, 40%)', 'hsla(210, 25%, 40%, .5)',
    'aliceblue', 'transparent',
]

COLOR4_ONLY = [
    'rgb(12 34 56 / 0.42)', 'rgba(12 34 56 / 0.42)', 'hsl(210 25% 40% / .5)',
    'hwb(210 25% 20% / .5)', 'lab(40% 20 -30 / .5)', 'lch(40% 30 210 / .5)',
    'oklab(40% .02 -.03 / .5)', 'oklch(40% .03 210 / .5)',
    'color(srgb .2 .4 .6 / .5)', 'color(display-p3 .2 .4 .6 / .5)',
    'rebeccapurple',
]

# Level 5 syntax must stay unsupported by color4 and must not be turned into a
# fallback color by the migration.
COLOR5_ONLY = ['device-cmyk(0 0 0 1)', 'light-dark(white, black)',
               'color(--brand .2 .4 .6 / .5)']

# Syntax neither entry accepts. Feeding these to a stand-in that substitutes a
# default for unparsed colors would silently change the report.
UNPARSEABLE = [
    'lab(40, 20, -30)', 'rgb(51, 102, 30%)', 'color(srgb 1 1)', 'none',
    '#12', 'rgb(51 102 153 /)', 'var(--hint-color)',
]


CURRENT_COLOR_CASES = ('currentcolor', 'currentColor', 'CURRENTCOLOR')


def _is_ambiguous(value):
    return value is None or isinstance(value, str)


@pytest.mark.parametrize(('label', 'css', 'expected'), SHARED_CASES,
                         ids=[f'{label}:{css}' for label, css, _ in SHARED_CASES])
@pytest.mark.parametrize(('entry_name', 'entry'), ENTRIES,
                         ids=[name for name, _ in ENTRIES])
def test_seeded_shared_corpus_round_trips_through_real_pipeline(
        entry_name, entry, label, css, expected):
    """Both entries read the same channel and alpha values, and the declaration
    survives write-back and reparse unchanged."""
    declaration, _, parsed = _parse_both_from_declaration(css)
    value = parsed[entry_name]
    assert value is not None, f'{entry_name} rejected shared syntax {css!r}'
    # ``hsl`` is kept as ``hsl`` by color4 but converted to sRGB by color3,
    # so compare both entries after normalizing to sRGB (alpha included).
    srgb3 = _srgb_rgba(parsed['color3'])
    srgb4 = _srgb_rgba(parsed['color4'])
    for came_from_3, came_from_4 in zip(srgb3, srgb4):
        assert came_from_3 == pytest.approx(came_from_4, abs=1e-12), (
            f'entries disagree for {css!r}: {srgb3} != {srgb4}')

    actual = _srgb_rgba(value)
    assert len(actual) == len(expected)
    for got, want in zip(actual, expected):
        assert got == pytest.approx(want, abs=1e-12), (label, css, actual)

    written, before, reparsed = _write_back_and_reparse(declaration, entry)
    assert written == f'color:{css}', (css, written)
    assert _signature(before) == _signature(value)
    assert _signature(reparsed) == _signature(value), (
        f'round trip changed {css!r}: {_signature(value)} -> '
        f'{_signature(reparsed)}')


@pytest.mark.parametrize('css', BOTH_ENTRIES)
def test_both_entries_read_the_same_shared_syntax(css):
    declaration, _, parsed = _parse_both_from_declaration(css)
    assert parsed['color3'] is not None, f'color3 rejected {css!r}'
    assert parsed['color4'] is not None, f'color4 rejected {css!r}'
    srgb3 = _srgb_rgba(parsed['color3'])
    srgb4 = _srgb_rgba(parsed['color4'])
    for came_from_3, came_from_4 in zip(srgb3, srgb4):
        assert came_from_3 == pytest.approx(came_from_4, abs=1e-12), (
            f'entries disagree for {css!r}: {srgb3} != {srgb4}')
    written, before, after = _write_back_and_reparse(declaration, parse_color4)
    assert written == f'color:{css}'
    assert _signature(after) == _signature(before)


@pytest.mark.parametrize('css', COLOR4_ONLY)
def test_color4_only_syntax_is_accepted_by_the_new_entry(css):
    declaration, _, parsed = _parse_both_from_declaration(css)
    assert parsed['color3'] is None, f'color3 unexpectedly accepted {css!r}'
    value = parsed['color4']
    assert value is not None, f'color4 rejected {css!r}'
    assert not _is_ambiguous(value), (css, value)
    written, before, reparsed = _write_back_and_reparse(declaration, parse_color4)
    assert written == f'color:{css}'
    assert _signature(before) == _signature(value)
    assert _signature(reparsed) == _signature(before)


@pytest.mark.parametrize('css', COLOR4_ONLY)
def test_color4_only_alpha_is_preserved_not_defaulted(css):
    """A dropped or defaulted alpha would show up here as alpha == 1."""
    declaration, _, parsed = _parse_both_from_declaration(css)
    value = parsed['color4']
    # ``rebeccapurple`` is fully opaque; every other sample carries alpha
    # below 1 in the source text.
    expected_alpha = 1.0 if css == 'rebeccapurple' else pytest.approx(
        _alpha_from_css(css), abs=1e-12)
    assert value.alpha == expected_alpha, (css, value)
    _, _, reparsed = _write_back_and_reparse(declaration, parse_color4)
    assert reparsed.alpha == expected_alpha, (css, reparsed)


def _alpha_from_css(css):
    if '/' not in css:
        return 1.0
    raw = css.split('/', 1)[1].rstrip(')').strip()
    if raw.endswith('%'):
        return float(raw[:-1]) / 100
    return float(raw)


@pytest.mark.parametrize(('entry_name', 'entry'), ENTRIES,
                         ids=[name for name, _ in ENTRIES])
@pytest.mark.parametrize('css', BOTH_ENTRIES + COLOR4_ONLY)
def test_string_and_component_value_entry_styles_agree(entry_name, entry, css):
    """The generator hands over a declaration token; other callers pass a
    string.  Both documented entry styles must agree (including agreement
    that color3 rejects color4-only syntax)."""
    _, token, _ = _parse_both_from_declaration(css)
    from_token = _signature(entry(token))
    from_string = _signature(entry(css))
    assert from_token == from_string, (
        f'{entry_name} disagreed between token and string input '
        f'for {css!r}: {from_token} != {from_string}')


@pytest.mark.parametrize('css', COLOR5_ONLY)
def test_color5_only_syntax_stays_unresolved_for_both_entries(css):
    declaration, _, parsed = _parse_both_from_declaration(css)
    assert parsed['color3'] is None
    assert parsed['color4'] is None
    written = declaration.serialize()
    assert written == f'color:{css}'


@pytest.mark.parametrize('css', UNPARSEABLE)
def test_unparseable_input_stays_unresolved_for_both_entries(css):
    _, _, parsed = _parse_both_from_declaration(css)
    assert parsed['color3'] is None, f'color3 invented a color for {css!r}'
    assert parsed['color4'] is None, f'color4 invented a color for {css!r}'


@pytest.mark.parametrize(('entry_name', 'entry'), ENTRIES,
                         ids=[name for name, _ in ENTRIES])
@pytest.mark.parametrize('css', CURRENT_COLOR_CASES)
def test_current_color_is_a_context_marker_not_a_stand_in_color(
        entry_name, entry, css):
    declaration, token = _declaration_token(css)
    value = entry(token)
    assert isinstance(value, str), f'{entry_name} resolved {css!r} without context'
    assert value.lower() == 'currentcolor'
    # The marker must survive write-back; it must not become a default color.
    written, before, reparsed = _write_back_and_reparse(declaration, entry)
    assert written == f'color:{css}'
    assert isinstance(before, str)
    assert isinstance(reparsed, str)
    assert before.lower() == 'currentcolor'
    assert reparsed.lower() == 'currentcolor'


def test_current_color_is_not_evaluated_without_the_color_context():
    """``currentColor`` needs the used ``color`` value; these tests only
    exercise the parser.  Resolving it here would be a product bug, so a
    contrast check must require a resolved replacement first."""
    declaration, token = _declaration_token('currentColor')
    value = parse_color4(token)
    assert isinstance(value, str)
    assert value.lower() == 'currentcolor'
    # It is not a background/foreground key, so it cannot be composited.
    with pytest.raises(KeyError):
        BACKGROUNDS[value]
    assert declaration.serialize() == 'color:currentColor'


THRESHOLD_CASES = [
    # (id, CSS, foreground rgb 0..1, alpha, readable on white, on slate)
    ('black_a53', 'rgba(0, 0, 0, 0.53)', (0.0, 0.0, 0.0), 0.53, False, False),
    ('black_a54', 'rgba(0, 0, 0, 0.54)', (0.0, 0.0, 0.0), 0.54, True, False),
    ('gray143_a54', 'rgba(143, 143, 143, 0.54)',
     (143 / 255,) * 3, 0.54, False, False),
    ('gray143_a99', 'rgba(143, 143, 143, 0.99)',
     (143 / 255,) * 3, 0.99, False, False),
    ('gray143_a100', 'rgba(143, 143, 143, 1)',
     (143 / 255,) * 3, 1.0, False, True),
]

# Frozen reference ratios, independently computed from the channel integers.
THRESHOLD_RATIOS = {
    ('black_a53', 'white'): 4.424467976,
    ('black_a54', 'white'): 4.587807276,
    ('gray143_a54', 'white'): 1.771489221,
    ('gray143_a99', 'white'): 3.187586579,
    ('gray143_a100', 'white'): 3.233980204,
    ('black_a53', 'slate'): 1.266731073,
    ('black_a54', 'slate'): 1.270978006,
    ('gray143_a54', 'slate'): 2.320507118,
    ('gray143_a99', 'slate'): 4.478784347,
    ('gray143_a100', 'slate'): 4.539025458,
}


def _assert_threshold_sample(value, css, foreground, alpha, background_name,
                             expected_readable):
    """Assert alpha is preserved and the composited ratio meets or misses 4.5."""
    actual = _srgb_rgba(value)
    assert len(actual) == 4
    for got, want in zip(actual, (*foreground, alpha)):
        assert got == pytest.approx(want, abs=1e-12), (css, actual)
    # Explicitly: alpha is not lost and is not replaced with 1.
    assert value.alpha == pytest.approx(alpha, abs=1e-12), (css, value.alpha)

    background = BACKGROUNDS[background_name]
    composite = _composite(actual[:3], background, actual[3])
    ratio = _contrast_ratio(composite, background)
    assert (ratio >= MIN_CONTRAST) is expected_readable, (
        f'{css} on {background_name}: ratio {ratio:.6f}, '
        f'expected readable={expected_readable}')
    return ratio


@pytest.mark.parametrize(('entry_name', 'entry'), ENTRIES,
                         ids=[name for name, _ in ENTRIES])
@pytest.mark.parametrize('background_name', sorted(BACKGROUNDS))
@pytest.mark.parametrize(('case_id', 'css', 'foreground', 'alpha',
                          'readable_on_white', 'readable_on_slate'),
                         THRESHOLD_CASES, ids=[case[0] for case in THRESHOLD_CASES])
def test_threshold_hint_is_composited_and_checked_after_round_trip(
        entry_name, entry, background_name, case_id, css, foreground, alpha,
        readable_on_white, readable_on_slate):
    """Composite each sample against each background, then judge 4.5:1.

    Expected alpha and opacity are asserted separately so a stand-in that
    drops alpha cannot pass by looking opaque; the reference ratio is
    recomputed from the parsed color and must match the frozen value.
    """
    written, before, after = _write_back_and_reparse(
        _declaration_token(css)[0], entry)
    assert written == f'color:{css}'
    assert _signature(before) == _signature(after)
    expected_readable = {'white': readable_on_white,
                         'slate': readable_on_slate}[background_name]
    ratio = _assert_threshold_sample(
        before, css, foreground, alpha, background_name, expected_readable)
    # Reparsing must not change the readability conclusion.
    _assert_threshold_sample(
        after, css, foreground, alpha, background_name, expected_readable)
    expected_ratio = THRESHOLD_RATIOS[(case_id, background_name)]
    assert ratio == pytest.approx(expected_ratio, abs=RATIO_TOLERANCE), (
        css, background_name, ratio)


def test_threshold_pairs_bracket_the_4_5_limit_on_each_background():
    """Sanity-check the chosen samples really straddle 4.5:1."""
    for background_name, background in BACKGROUNDS.items():
        results = []
        for _, css, foreground, alpha, _, _ in THRESHOLD_CASES:
            composite = _composite(foreground, background, alpha)
            results.append(_contrast_ratio(composite, background))
        assert min(results) < MIN_CONTRAST < max(results), (
            background_name, results)
    # Two independent backgrounds are required to make the claim.
    assert len(BACKGROUNDS) >= 2


# A smallest input that can be rerun alone to show a missed alpha or a
# premature default.  ``-k REPRO`` runs only this sample.
REPRO = 'rgba(0, 0, 0, 0.53)'


def test_repro_case_is_self_contained_and_small():
    declaration, _, parsed = _parse_both_from_declaration(REPRO)
    assert parsed['color3'] is not None and parsed['color4'] is not None
    alpha = _srgb_rgba(parsed['color4'])[3]
    assert alpha == pytest.approx(0.53, abs=1e-12)
    assert declaration.serialize() == f'color:{REPRO}'


def _entry_that_drops_alpha(token):
    """Stand-in bug: channels are read but alpha is silently defaulted."""
    color = parse_color4(token)
    if isinstance(color, Color):
        return Color(color.space, color.coordinates, 1.0)
    return color


def _entry_that_defaults_unparsed_colors(token):
    """Stand-in bug: an unparsed color becomes an opaque default."""
    color = parse_color4(token)
    return color if color is not None else Color('srgb', (0, 0, 0), 1.0)


def test_threshold_assertions_reject_an_entry_that_drops_alpha():
    """The same production assertion must fail when alpha is defaulted."""
    _, token = _declaration_token('rgba(143, 143, 143, 0.99)')
    with_alpha = parse_color4(token)
    without_alpha = _entry_that_drops_alpha(token)
    assert without_alpha.alpha == 1.0
    assert with_alpha.alpha == pytest.approx(0.99, abs=1e-12)
    _assert_threshold_sample(
        with_alpha, 'rgba(143, 143, 143, 0.99)', (143 / 255,) * 3, 0.99,
        'slate', expected_readable=False)
    with pytest.raises(AssertionError):
        _assert_threshold_sample(
            without_alpha, 'rgba(143, 143, 143, 0.99)', (143 / 255,) * 3,
            0.99, 'slate', expected_readable=False)


def test_unparseable_assertions_reject_an_entry_that_defaults_colors():
    """The same 'stays unresolved' assertion must fail for an opaque default."""
    for css in UNPARSEABLE:
        _, token = _declaration_token(css)
        assert parse_color3(token) is None
        assert parse_color4(token) is None
        defaulted = _entry_that_defaults_unparsed_colors(token)
        assert defaulted is not None, css  # the buggy stand-in always resolves
        assert _signature(defaulted) == ('srgb', (0.0, 0.0, 0.0), 1.0)
        with pytest.raises(AssertionError):
            assert defaulted is None, f'{css} should have stayed unresolved'
