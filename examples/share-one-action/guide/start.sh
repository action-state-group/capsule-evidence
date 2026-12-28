# Source from the app root after activating its Python environment.
unset ONE_ACTION_HOME
ONE_ACTION_HOME=$(python ../guide/unpack.py \
  5291ac24c9bd838024361ed9fba2bef8147198504da8adf00ef260984aa2d640) &&
export ONE_ACTION_HOME &&
export PYTHONPATH="$ONE_ACTION_HOME/kit${PYTHONPATH:+:$PYTHONPATH}" &&
echo "$ONE_ACTION_HOME"
