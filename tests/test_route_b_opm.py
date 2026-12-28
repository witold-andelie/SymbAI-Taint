"""The Route B OPM views, their rules and the comparison with the figure of the paper."""
import shutil

import pytest

from scripts import route_b_opm as opm

pytestmark = pytest.mark.skipif(shutil.which("dot") is None, reason="Graphviz is not available")


@pytest.fixture(scope="module")
def models():
    env = opm.workspace_environment()
    return {view: opm.load(view, shutil.which("dot"), env) for view in opm.VIEWS}


def test_views_are_valid_and_the_sentences_are_current(models):
    for view, model in models.items():
        opm.check(view, *model)
    opm.check_refinement(models)
    assert (opm.MODELS / "OPL.md").read_text(encoding="utf-8") == opm.opl(models)
    assert all(len(opm.sentences(nodes, links)[1]) == len(links) for _, nodes, links in models.values())


@pytest.mark.parametrize("target,message", [("Choosing", "outside the evaluation"), ("SymbolicChecking", "outside the evaluation")])
def test_a_correct_answer_must_not_reach_a_checker_or_the_choice(models, target, message):
    model, nodes, links = models["study_system"]
    with pytest.raises(ValueError, match=message):
        opm.check("study_system", model, nodes, links + [("CorrectAnswer", "instrument", target)])


def test_a_way_back_without_a_repair_is_found(models):
    model, nodes, links = models["study_system"]
    with pytest.raises(ValueError, match="without a repair"):
        opm.check("study_system", model, nodes, links + [("Headroom", "instrument", "Choosing")])


def tikz(links):
    style = {v: k for k, v in opm.TIKZ.items()}
    return "\n".join(r"\draw[%s] (a) -- (b); %% link: %s %s %s" % (style[r], a, r, b) for a, r, b in links)


def test_figure_must_have_exactly_the_links_of_the_view(models, tmp_path):
    links, path = models["study_system"][2], tmp_path / "figure.tex"
    path.write_text(tikz(links) + "\n\\draw[needed] (0,0) -- (1,0); % legend\n", encoding="utf-8")
    assert opm.compare_figure(path, links) == len(links)
    for text in (tikz(links[:-1]), tikz(links + [("CorrectAnswer", "instrument", "Choosing")]),
                 tikz(links).replace(" % link: " + " ".join(links[0]), ""), tikz(links).replace("[needed]", "[yields]", 1)):
        path.write_text(text, encoding="utf-8")
        with pytest.raises(ValueError):
            opm.compare_figure(path, links)
