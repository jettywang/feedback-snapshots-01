# Process [link](<to> "stuff")

from ..common.utils import isStrSpace, normalizeReference
from .state_inline import StateInline


def link(state: StateInline, silent: bool) -> bool:
    href = ""
    title = ""
    label = None
    ref_form: str | None = None
    oldPos = state.pos
    maximum = state.posMax
    start = state.pos
    parseReference = True

    # Optional reference provenance recording (see markdown_it.provenance).
    # The sink is only present when the opt-in recorder drives the parse;
    # normal parsing never reads or writes it.
    prov_events = state.env.get("reference_provenance_events")

    if state.src[state.pos] != "[":
        return False

    labelStart = state.pos + 1
    labelEnd = state.md.helpers.parseLinkLabel(state, state.pos, True)

    # parser failed to find ']', so it's not a valid link
    if labelEnd < 0:
        return False

    pos = labelEnd + 1

    if pos < maximum and state.src[pos] == "(":
        #
        # Inline link
        #

        # might have found a valid shortcut link, disable reference parsing
        parseReference = False

        # [link](  <href>  "title"  )
        #        ^^ skipping these spaces
        pos += 1
        while pos < maximum:
            ch = state.src[pos]
            if not isStrSpace(ch) and ch != "\n":
                break
            pos += 1

        if pos >= maximum:
            return False

        # [link](  <href>  "title"  )
        #          ^^^^^^ parsing link destination
        start = pos
        res = state.md.helpers.parseLinkDestination(state.src, pos, state.posMax)
        if res.ok:
            href = state.md.normalizeLink(res.str)
            if state.md.validateLink(href):
                pos = res.pos
            else:
                href = ""

            # [link](  <href>  "title"  )
            #                ^^ skipping these spaces
            start = pos
            while pos < maximum:
                ch = state.src[pos]
                if not isStrSpace(ch) and ch != "\n":
                    break
                pos += 1

            # [link](  <href>  "title"  )
            #                  ^^^^^^^ parsing link title
            res = state.md.helpers.parseLinkTitle(state.src, pos, state.posMax)
            if pos < maximum and start != pos and res.ok:
                title = res.str
                pos = res.pos

                # [link](  <href>  "title"  )
                #                         ^^ skipping these spaces
                while pos < maximum:
                    ch = state.src[pos]
                    if not isStrSpace(ch) and ch != "\n":
                        break
                    pos += 1

        if pos >= maximum or state.src[pos] != ")":
            # parsing a valid shortcut link failed, fallback to reference
            parseReference = True

        pos += 1

    if parseReference:
        #
        # Link reference
        #
        if pos < maximum and state.src[pos] == "[":
            start = pos + 1
            pos = state.md.helpers.parseLinkLabel(state, pos)
            if pos >= 0:
                label = state.src[start:pos]
                pos += 1
                ref_form = "collapsed" if label == "" else "full"
            else:
                pos = labelEnd + 1
        else:
            pos = labelEnd + 1
            ref_form = "shortcut"

        # covers label == '' and label == undefined
        # (collapsed reference link and shortcut reference link respectively)
        if not label:
            label = state.src[labelStart:labelEnd]
            if ref_form is None:
                ref_form = "shortcut"

        label = normalizeReference(label)

        ref = state.env.get("references", {}).get(label, None)
        if not ref:
            if prov_events is not None and not silent:
                prov_events.append(
                    {
                        "stage": "reference_miss",
                        "src_start": oldPos,
                        "src_end": pos,
                        "text_start": labelStart,
                        "text_end": labelEnd,
                        "text": state.src[labelStart:labelEnd],
                        "raw": state.src[oldPos:pos],
                        "ref_label": label,
                        "ref_form": ref_form,
                    }
                )
            state.pos = oldPos
            return False

        href = ref["href"]
        title = ref["title"]

    #
    # We found the end of the link, and know for a fact it's a valid link
    # so all that's left to do is to call tokenizer.
    #
    if not silent:
        state.pos = labelStart
        state.posMax = labelEnd

        token = state.push("link_open", "a", 1)
        token.attrs = {"href": href}

        if title:
            token.attrSet("title", title)

        # note, this is not part of markdown-it JS, but is useful for renderers
        if label and state.md.options.get("store_labels", False):
            token.meta["label"] = label

        if prov_events is not None:
            prov_events.append(
                {
                    "stage": "link_open",
                    "token": token,
                    "src_start": oldPos,
                    "src_end": pos,
                    "text_start": labelStart,
                    "text_end": labelEnd,
                    "text": state.src[labelStart:labelEnd],
                    "raw": state.src[oldPos:pos],
                    "href": href,
                    "title": title,
                    "ref_label": label if parseReference else None,
                    "ref_form": ref_form if parseReference else "inline",
                }
            )

        state.linkLevel += 1
        state.md.inline.tokenize(state)
        state.linkLevel -= 1

        token = state.push("link_close", "a", -1)

    state.pos = pos
    state.posMax = maximum
    return True
