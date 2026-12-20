"""Compare two local Buildx OCI exports with SPDX SBOMs and provenance (Python 3.14+)."""

import argparse
import gzip
import hashlib
import json
import tarfile
from compression import zstd


def inspect(path, codec):
    with tarfile.open(path, 'r:') as archive:
        def blob(ref):
            member = archive.getmember('blobs/' + ref['digest'].replace(':', '/'))
            if not member.isfile() or member.size != ref['size']:
                raise ValueError('invalid OCI blob')
            return archive.extractfile(member)

        def metadata(ref):
            data = blob(ref).read()
            if 'sha256:' + hashlib.sha256(data).hexdigest() != ref['digest']:
                raise ValueError('OCI metadata digest mismatch')
            return json.loads(data)

        index = json.load(archive.extractfile('index.json'))
        if len(index['manifests']) == 1 and index['manifests'][0]['mediaType'].endswith('index.v1+json'):
            index = metadata(index['manifests'][0])
        ref, = (m for m in index['manifests'] if m['platform']['os'] == 'linux')
        attestation, = (m for m in index['manifests'] if m['platform']['os'] != 'linux')
        manifest = metadata(ref)
        config = metadata(manifest['config'])
        layers = manifest['layers']
        if not layers or config['os'] != 'linux' or ref['platform']['architecture'] != config['architecture']:
            raise ValueError('expected a matching Linux runtime image')
        annotations = attestation['annotations']
        if (attestation['platform']['os'] != 'unknown' or
                annotations['vnd.docker.reference.type'] != 'attestation-manifest' or
                annotations['vnd.docker.reference.digest'] != ref['digest']):
            raise ValueError('attestation does not reference the runtime image')
        predicates = set()
        for descriptor in metadata(attestation)['layers']:
            statement = metadata(descriptor)
            subjects = {'sha256:' + s['digest']['sha256'] for s in statement['subject']}
            if (descriptor['mediaType'] != 'application/vnd.in-toto+json' or
                    statement['_type'] != 'https://in-toto.io/Statement/v1' or
                    descriptor['annotations']['in-toto.io/predicate-type'] != statement['predicateType'] or
                    not statement['predicate'] or subjects != {ref['digest']}):
                raise ValueError('expected an in-toto statement for the runtime digest')
            predicates.add(statement['predicateType'])
        if not {'https://spdx.dev/Document', 'https://slsa.dev/provenance/v1'} <= predicates:
            raise ValueError('missing SPDX SBOM or SLSA provenance')
        decompress = gzip.open if codec == 'gzip' else zstd.open
        for layer, expected in zip(layers, config['rootfs']['diff_ids'], strict=True):
            if layer['mediaType'] != 'application/vnd.oci.image.layer.v1.tar+' + codec:
                raise ValueError(f'expected only {codec} layers; check force-compression')
            if 'sha256:' + hashlib.file_digest(blob(layer), 'sha256').hexdigest() != layer['digest']:
                raise ValueError('compressed layer digest mismatch')
            with decompress(blob(layer), 'rb') as stream:
                if 'sha256:' + hashlib.file_digest(stream, 'sha256').hexdigest() != expected:
                    raise ValueError('uncompressed layer digest mismatch')
        return (ref['platform'], config['config'], config['rootfs']), layers


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('gzip_export')
parser.add_argument('zstd_export')
args = parser.parse_args()
left, before = inspect(args.gzip_export, 'gzip')
right, after = inspect(args.zstd_export, 'zstd')
if left != right:
    parser.error('architecture, runtime configuration or ordered uncompressed layers differ')
gzip_bytes = sum(layer['size'] for layer in before)
zstd_bytes = sum(layer['size'] for layer in after)
shared = {layer['digest'] for layer in before} & {layer['digest'] for layer in after}
print(f"linux/{left[0]['architecture']}: {len(before)} layers, {gzip_bytes:,} gzip bytes, {zstd_bytes:,} zstd bytes, "
      f'{gzip_bytes - zstd_bytes:,} saved, {len(shared)} reusable compressed blobs')
