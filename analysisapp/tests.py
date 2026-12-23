from django.test import SimpleTestCase,Client
from .dataset import generate,extract
from .ml import study,predict
class ResearchTests(SimpleTestCase):
    def test_deterministic(self): self.assertEqual(generate(),generate())
    def test_bad_url(self):
        for value in ['file:///etc/passwd','https://','https://user:pw@example.org','not a url']:
            with self.assertRaises(ValueError):extract(value)
    def test_no_network(self): self.assertEqual(len(extract('https://example.org')),7)
    def test_prediction(self):
        r=predict(extract('https://example.org'));self.assertTrue(0<=r['score']<=100)
        _,_,metrics,counts=study();self.assertEqual(counts['total'],1200);self.assertEqual(len(metrics),3)
    def test_get_post(self):
        c=Client();self.assertContains(c.get('/'),'Try the demo');self.assertContains(c.post('/',{'url':'https://example.org'}),'Model:');self.assertContains(c.post('/',{'url':'invalid'}),'valid HTTP or HTTPS')
    def test_health(self): self.assertEqual(Client().get('/health/').json(),{'status':'ok'})
