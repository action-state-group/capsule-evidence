# Source from the app root after activating its Python environment.
unset ONE_ACTION_HOME
ONE_ACTION_HOME=$(python ../guide/unpack.py \
  e7ba605190085ca6799b1f75f14537f94dbb8fb52b228f2b65ef9736fceabc0c) &&
export ONE_ACTION_HOME &&
export PYTHONPATH="$ONE_ACTION_HOME/kit${PYTHONPATH:+:$PYTHONPATH}" &&
echo "$ONE_ACTION_HOME"
