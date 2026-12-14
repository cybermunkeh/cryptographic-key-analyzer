"""Explicitly generate disposable, non-production key fixtures in samples/."""
from pathlib import Path
from sample_factory import make_samples

if __name__ == '__main__':
    folder=Path(__file__).parent/'samples'
    folder.mkdir(exist_ok=True)
    samples=make_samples()
    for name,(data,password) in samples.items():
        (folder/name).write_bytes(data)
    from parser_fixtures import make_parser_samples
    extras=make_parser_samples(samples)
    for name,data in extras.items(): (folder/name).write_bytes(data)
    print(f'{len(samples)+len(extras)} synthetic fixtures written to {folder}; password: test-only')
