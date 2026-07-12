# SentinelRT QNX scripts

## Start on target

Copy the built `sentinelrtd` and `sentinelrt_qnx` binaries into this directory on the QNX target, then run:

```sh
./start_sentinelrt.sh /home/qnxuser/data/X-IIoTID\ dataset.csv
```

Optional arguments:

```sh
./start_sentinelrt.sh /path/to/X-IIoTID\ dataset.csv /home/qnxuser/logs /home/qnxuser/sentinelrtd.model 200
```

The script sets:

- `SENTINELRT_DATA_PATH`
- `SENTINELRT_LOG_PATH`
- `SENTINELRT_MODEL_PATH`
- `SENTINELRT_REPLAY_DELAY_MS`

It starts the daemon in the background and the viewer in the foreground.

## Boot / daemon only

For QNX startup, use the daemon-only launcher:

```sh
./boot_sentinelrt.sh /home/qnxuser/data/X-IIoTID\ dataset.csv
```

This is the script to call from your boot sequence or init hook. It detaches and writes `boot.out` and `sentinelrtd.pid` under the selected log directory.

## Import dataset

Copy the real dataset into the target cache:

```sh
./import_dataset.sh /mnt/c/Users/pc/qnx/data/X-IIoTID\ dataset.csv
```

## Deploy to target

If the target exposes SSH:

```sh
./deploy_to_target.sh qnxuser@192.168.2.250 /home/qnxuser/qnx
```

The script copies the built daemon, viewer, and the helper scripts into the target directory.
