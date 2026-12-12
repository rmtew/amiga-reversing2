"""Normal-route authored predicate acceptance and withdrawal."""
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.predicate_review import authored_predicate_review


def test_authored_predicate_needs_explicit_bounded_review_and_can_be_withdrawn(tmp_path):
    with real_server() as origin:
        authored_predicate_review(Session(origin,{'root':tmp_path,'target':'unused'}))
