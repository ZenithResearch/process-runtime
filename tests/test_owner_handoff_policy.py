from dataclasses import replace
import unittest

from process_runtime.authority import DEFAULT_AUDIENCE, OwnerRuntimeStore, PermissionRule, ReceiverPolicy
from process_runtime.domain import DomainError
from process_runtime.receiver_config import ReceiverConfigurationError
from test_procedure_composition import _StartupFixture, write


store = {"store_id":"11111111-1111-4111-8111-111111111111", "dataset_epoch":"22222222-2222-4222-8222-222222222222"}
resource = "runs/original-run"
operation = "runtime.run.cancel.v1"
legacy = {"schema":"runtime.command.v1", "operation":"run.cancel"}
owner = {"schema":"owner.runtime-command.v1", "operation":"run.cancel", "expected_store":store}
now = 1500


def grant(**options):
    return PermissionRule("worker", operation, resource, "allow", 1000, 2000, **options)


def policy(*rules):
    return ReceiverPolicy(DEFAULT_AUDIENCE, (), (), rules)


class HandoffPolicyTests(unittest.TestCase):
    def authorize(self, rules, request):
        return rules.require_permission("worker", "fixture-key", operation, resource, now, request=request)

    def test_legacy_and_owner_wire_require_their_own_permissions(self):
        old = grant()
        selected = grant(owner_runtime_store=OwnerRuntimeStore.parse(store))
        self.authorize(policy(old), legacy)
        self.authorize(policy(selected), owner)
        for rules,request in ((policy(old),owner),(policy(selected),legacy),
                              (policy(selected),{**owner,"expected_store":{**store,"dataset_epoch":store["store_id"]}})):
            with self.subTest(rules=rules,request=request), self.assertRaises(DomainError):
                self.authorize(rules,request)
        deny = replace(old,effect="deny")
        with self.assertRaises(DomainError):
            self.authorize(policy(selected,deny),owner)

    def test_scoped_probe_matches_the_store_and_unscoped_r1_probe_is_preserved(self):
        probe = "runtime.store.describe.v1"
        unscoped = replace(grant(),operation=probe,resource="store")
        selected = replace(unscoped,owner_runtime_store=OwnerRuntimeStore.parse(store))
        request = {"schema":"owner.store-query.v1","operation":"store.describe","expected_store":store}
        rules = policy(unscoped,selected)
        self.assertEqual(rules.matching_permissions("worker","fixture-key",probe,"store",request),[unscoped,selected])
        self.assertEqual(rules.matching_permissions("worker","fixture-key",probe,"store",{**request,"expected_store":None}),[unscoped])


class HandoffFilePolicy(_StartupFixture):
    def test_closed_reader_validates_the_optional_owner_store_before_admission(self):
        receiver=self.configure_candidate_catalog()
        rule={"subject_id":"worker","operation":operation,"resource":resource,"effect":"allow","not_before_ms":1000,
              "not_after_ms":2000,"resource_match":"exact","key_id":None,"active":True,"owner_runtime_store":store}
        self.policy["permissions"]=[rule]
        write(self.policy_file,self.policy)
        self.assertEqual(receiver.load_policy().rules[0].owner_runtime_store,OwnerRuntimeStore.parse(store))
        for change in ({"owner_runtime_store":None},{"owner_runtime_store":{**store,"extra":True}},
                       {"resource_match":"prefix","resource":"runs/"},{"operation":"runtime.run.get.v1"}):
            with self.subTest(change=change),self.assertRaises(ReceiverConfigurationError):
                self.policy["permissions"]=[{**rule,**change}]
                write(self.policy_file,self.policy)
                receiver.load_policy()
