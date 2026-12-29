# Source from the app root after activating its Python environment.
unset ONE_ACTION_HOME
ONE_ACTION_HOME=$(python ../guide/unpack.py \
  04f6d70e1a060cbc48b7807bfca1ba68a4cc988df201d1235b81ea39897f7c40) &&
export ONE_ACTION_HOME &&
export PYTHONPATH="$ONE_ACTION_HOME/kit${PYTHONPATH:+:$PYTHONPATH}" &&
echo "$ONE_ACTION_HOME"
