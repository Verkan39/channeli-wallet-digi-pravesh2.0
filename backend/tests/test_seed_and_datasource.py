import pytest
from django.core.exceptions import ImproperlyConfigured
from django.core.management import call_command

from issuer.datasource import demo_data
from issuer.datasource.base import get_data_source
from issuer.datasource.models import Person, Role, Student
from issuer.datasource.seeded import SeededDataSource


@pytest.fixture
def media(tmp_path, settings):
    settings.MEDIA_ROOT = tmp_path / "media"
    return settings.MEDIA_ROOT


@pytest.mark.django_db
class TestSeedDemo:
    def test_loads_every_demo_person(self, media):
        call_command("seed_demo")
        assert Person.objects.count() == len(demo_data.DEMO_PEOPLE)
        assert all(p.display_picture for p in Person.objects.all())

    def test_is_safe_to_run_twice_and_keeps_photos(self, media):
        call_command("seed_demo")
        before = {p.user_id: p.display_picture.name for p in Person.objects.all()}
        counts = (Person.objects.count(), Role.objects.count(), Student.objects.count())

        call_command("seed_demo")

        after = {p.user_id: p.display_picture.name for p in Person.objects.all()}
        assert after == before
        assert (
            Person.objects.count(),
            Role.objects.count(),
            Student.objects.count(),
        ) == counts

    def test_restores_edited_demo_data(self, media):
        call_command("seed_demo")
        Role.objects.filter(person__user_id="ciw-demo-aarav").update(
            active_status="HAS_BEEN_ACTIVE"
        )
        call_command("seed_demo")
        role = Role.objects.get(person__user_id="ciw-demo-aarav")
        assert role.active_status == "IS_ACTIVE"

    def test_reset_recreates_everything(self, media):
        call_command("seed_demo")
        Person.objects.create(user_id="extra", full_name="Extra Person")
        call_command("seed_demo", reset=True)
        assert not Person.objects.filter(user_id="extra").exists()
        assert Person.objects.count() == len(demo_data.DEMO_PEOPLE)


@pytest.mark.django_db
class TestSeededDataSource:
    @pytest.mark.parametrize("demo", demo_data.DEMO_PEOPLE, ids=lambda d: d.user_id)
    def test_returns_the_same_attributes_as_the_demo_definition(self, media, demo):
        call_command("seed_demo")
        stored = SeededDataSource().get_person(demo.user_id)

        expected = demo.to_attributes(stored.photo)
        # Role order from the database is not significant.
        assert sorted(stored.roles, key=lambda r: r.role) == sorted(
            expected.roles, key=lambda r: r.role
        )
        assert stored.student == expected.student
        assert stored.staff == expected.staff
        assert stored.residence == expected.residence
        assert stored.photo.startswith(b"\x89PNG")

    def test_unknown_subject_returns_none(self, media):
        assert SeededDataSource().get_person("nobody") is None

    def test_lists_subjects(self, media):
        call_command("seed_demo")
        subjects = dict(SeededDataSource().list_subjects())
        assert subjects["ciw-demo-aarav"] == "Aarav Sharma"

    def test_factory_uses_the_setting(self, settings):
        settings.DATA_SOURCE = "seeded"
        assert isinstance(get_data_source(), SeededDataSource)
        settings.DATA_SOURCE = "channeli"
        from issuer.datasource.channeli import ChanneliDataSource

        assert isinstance(get_data_source(), ChanneliDataSource)
        settings.DATA_SOURCE = "nope"
        with pytest.raises(ImproperlyConfigured):
            get_data_source()
