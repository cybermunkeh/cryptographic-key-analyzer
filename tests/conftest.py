import os
os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
import pytest
from sample_factory import make_samples

@pytest.fixture(scope='session')
def material():
    return make_samples()
