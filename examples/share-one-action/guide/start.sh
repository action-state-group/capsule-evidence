# Source from the app root after activating its Python environment.
unset ONE_ACTION_HOME
ONE_ACTION_HOME=$(python ../guide/unpack.py \
  d6929c0f0a189a09d7065d850ff2249dcf4b3ef298e3af8c635512876b433138) &&
export ONE_ACTION_HOME &&
export PYTHONPATH="$ONE_ACTION_HOME/kit${PYTHONPATH:+:$PYTHONPATH}" &&
echo "$ONE_ACTION_HOME"
