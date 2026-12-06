import pytest


@pytest.mark.scenario("layout")
def test_scenario_marker_is_registered(request):
    assert request.node.get_closest_marker("scenario") is not None
