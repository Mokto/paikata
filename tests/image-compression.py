"""Compare two local, single-platform Buildx OCI exports without extracting them (Python 3.14+)."""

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
        ref, = (m for m in index['manifests'] if m.get('platform', {}).get('os') != 'unknown')
        manifest = metadata(ref)
        config = metadata(manifest['config'])
        layers = manifest['layers']
        if not layers or config['os'] != 'linux':
            raise ValueError('expected a Linux runtime image')
        decompress = gzip.open if codec == 'gzip' else zstd.open
        for layer, expected in zip(layers, config['rootfs']['diff_ids'], strict=True):
            if layer['mediaType'] != 'application/vnd.oci.image.layer.v1.tar+' + codec:
                raise ValueError(f'expected only {codec} layers; check force-compression')
            if 'sha256:' + hashlib.file_digest(blob(layer), 'sha256').hexdigest() != layer['digest']:
                raise ValueError('compressed layer digest mismatch')
            with decompress(blob(layer), 'rb') as stream:
                if 'sha256:' + hashlib.file_digest(stream, 'sha256').hexdigest() != expected:
                    raise ValueError('uncompressed layer digest mismatch')
        return (config['architecture'], config['config'], config['rootfs']), layers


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
print(f'linux/{left[0]}: {len(before)} layers, {gzip_bytes:,} gzip bytes, {zstd_bytes:,} zstd bytes, '
      f'{gzip_bytes - zstd_bytes:,} saved, {len(shared)} reusable compressed blobs')
