"""Install only the qualified 186-byte integrity READ profile."""

import sys

from mixed_hardware_installer import main


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], profile_version='integrity-read-one-frame-v1', native_frames={134, 140},
                  targets=(186,), provenance='integrity_provenance',
                  const_tables=('p0.n_Ingress.read_request_full_profile', 'p0.n_Ingress.read_response_profile')))
