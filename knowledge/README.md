# Offline security taxonomy index

[catalog.json](catalog.json) is a small, curated index of identifiers, source URLs, and original defensive notes. It covers ATT&CK Enterprise, ATLAS, CWE, and the OWASP WSTG, API, and LLM references. Use the source and edition together with the identifier. A taxonomy label identifies a class or behavior. It does not establish local impact or reproducibility.

Run an offline lookup from the repository root.

```sh
python -m toolkit.knowledge_pack CWE-862 --index knowledge/catalog.json
```

The command returns matching identifiers and source links. The `notes` field in the catalog contains the accompanying defensive notes by source and identifier.

The [source registry](source-releases.json) records the source editions, public acquisition URLs, expected local filenames, and upstream terms. Review the [notice](NOTICE) before reproducing upstream material.

## Rebuild a broader metadata index

Download the six snapshots from the source registry into a local input directory, using the filenames in its `input` fields. Extract the named XML document from the CWE ZIP. Save the two OWASP edition index pages as HTML. Keep the downloaded inputs and the generated index outside the repository and import bundle.

Run the builder from the repository root with Python 3.10 or later.

```sh
python knowledge/import_official.py --inputs /path/to/snapshots --output /path/to/taxonomy-index.json
```

The builder reads local files and makes no network requests. It indexes active ATT&CK and ATLAS techniques, CWE weakness entries, WSTG checklist entries, and all ten index categories in each OWASP API and LLM edition. The output retains distinct WSTG topics that share an identifier in its `conflicts` field. Resolve those references by URL. The output omits upstream descriptions, examples, procedure text, and raw snapshots, and records a SHA-256 digest for each input. A rebuild from the same snapshots produces the same bytes. Keep the applicable upstream terms with any redistribution of the broader index.
